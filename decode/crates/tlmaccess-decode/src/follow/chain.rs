//! Steps 3 and 4 of `follow`: the walk of the policy chain from the baseline, the replacement of this Mac's own
//! unpublished version, and the hold on an unmatched recovery baseline (signer.md, "`follow`").
//!
//! An entry moves the baseline only after `advance` has admitted it under the admin keys of the baseline before it,
//! verified it again under those and its own, in both checks, and held it to what `policydoc.md`'s "Following the chain"
//! step 3 asks of a fetched version except its expiry. A version that the walk crosses was current when it was signed,
//! and a reader that was away for longer than its expiry must still reach the head and its revocations (PR 700).

use sha2::{Digest, Sha256};

use super::frame::Entry;
use super::refusal::{ChainStop, FollowRefusal};
use super::{Baseline, Crossed, Origin, Progress, Replaced};
use crate::head::{PolicyHead, Step};
use crate::names::hash_text;
use crate::policy::describe::{changed, need::need};
use crate::policy::{self, Policy, Stored};
use crate::refusal::{ChainFault, Refusal};
use crate::signed_entry::{SecondVerifier, Signed};

/// The baseline during the walk, and what step 4 needs to know about it.
pub(super) struct Held<'a> {
    pub(super) stored: Stored<'a>,
    pub(super) origin: Origin,
}

impl<'a> Held<'a> {
    /// Opens `baseline` as the stored policy, which is refused when it is not what its head says.
    pub(super) fn open(baseline: &'a Baseline) -> Result<Self, FollowRefusal> {
        Ok(Self {
            stored: Stored::open(&baseline.head).map_err(FollowRefusal::Baseline)?,
            origin: baseline.origin.clone(),
        })
    }

    pub(super) fn into_baseline(self) -> Baseline {
        Baseline {
            head: self.stored.into_head(),
            origin: self.origin,
        }
    }

    /// The baseline before this one, when step 4 may replace the baseline: it is a policy at version 2 or later that this
    /// helper signed, and no entry of a `follow` has matched it since. A baseline at version 1 is cleared by
    /// `forget-first-publish` instead.
    fn replaceable_from(&self) -> Option<&PolicyHead> {
        match &self.origin {
            Origin::Signed {
                before: Some(before),
                matched: false,
            } if self.stored.head().version() >= 2 => Some(before),
            // A recovery or move baseline has no baseline before it to check a replacement against.
            _ => None,
        }
    }

    /// Records that an entry has the baseline's hash, which is this helper's own version as the coordinator holds it.
    fn match_entry(&mut self) {
        // No catch-all, so that a new origin has to say whether a match marks it.
        match &mut self.origin {
            Origin::Signed { matched, .. }
            | Origin::Recovery { matched }
            | Origin::Move { matched } => {
                *matched = true;
            }
            Origin::Followed => {}
        }
    }
}

/// A policy that `advance` verified and checked, with the head that the baseline becomes.
pub(super) struct Advanced {
    head: PolicyHead,
    policy: Policy,
    crossed: Crossed,
}

/// Walks the policy entries from the baseline, oldest first. Each entry that passes becomes the baseline before the next
/// is read, so a refusal at 1 entry leaves the baseline that the entries before it reached.
pub(super) fn walk(
    progress: &mut Progress<'_>,
    entries: &[Entry<'_>],
    verifier: &dyn SecondVerifier,
) -> Result<(), FollowRefusal> {
    for entry in entries {
        take(progress, entry, verifier)?;
    }
    Ok(())
}

/// Where an entry stands against the baseline, by what can be known of it before it is verified.
enum Place {
    /// The baseline's own bytes.
    Held,
    /// A version below the baseline's, which is skipped.
    Below,
    /// The baseline's version and another document.
    Fork,
    /// Any other document, which has to be the version after the baseline.
    Ahead,
}

fn place(head: &PolicyHead, document: &[u8]) -> Place {
    if Sha256::digest(document).as_slice() == head.hash().as_slice() {
        return Place::Held;
    }
    // The version is read from bytes that nothing has verified. It decides only whether the entry is ignored, which can
    // lose an entry and never trusts one.
    match Policy::claimed_version(document) {
        Some(version) if version < head.version() => Place::Below,
        Some(version) if version == head.version() => Place::Fork,
        _ => Place::Ahead,
    }
}

fn take(
    progress: &mut Progress<'_>,
    entry: &Entry<'_>,
    verifier: &dyn SecondVerifier,
) -> Result<(), FollowRefusal> {
    let held = progress.held.as_mut().ok_or(FollowRefusal::NoBaseline)?;
    match place(held.stored.head(), entry.document) {
        Place::Held => held.match_entry(),
        Place::Below => {}
        // Step 4: the baseline's own admin keys hold the recovery key that signed it, so no version that they verify
        // shows that the chain holds it, and with nothing before it a fork can't be told from a publish that never
        // landed. Only an entry with its own bytes ends the hold.
        Place::Fork | Place::Ahead if held.origin.is_unmatched_recovery() => {
            return Err(FollowRefusal::UnconfirmedRecovery {
                version: held.stored.head().version(),
            });
        }
        Place::Fork => replace(progress, entry, verifier)?,
        Place::Ahead => {
            let version = next_version(held.stored.head());
            let advanced = advance(&held.stored, entry, verifier)
                .map_err(|stop| FollowRefusal::Chain { version, stop })?;
            progress.cross(advanced);
        }
    }
    Ok(())
}

/// Step 4: an entry at the baseline's version that is another document replaces the baseline when this helper signed the
/// baseline and the coordinator took another device's version at that place, which the entry shows by following the
/// version before the baseline. Otherwise it is a fork. An entry that step 4 takes up and that fails its checks is a
/// plain refusal with that check's reason and never a fork, because only the hash mismatch with a baseline that no
/// step takes up names one.
fn replace(
    progress: &mut Progress<'_>,
    entry: &Entry<'_>,
    verifier: &dyn SecondVerifier,
) -> Result<(), FollowRefusal> {
    let held = progress.held.as_ref().ok_or(FollowRefusal::NoBaseline)?;
    let version = held.stored.head().version();
    let before = held
        .replaceable_from()
        .ok_or(FollowRefusal::Fork { version })?;
    let before = Stored::open(before).map_err(FollowRefusal::Baseline)?;
    let advanced =
        advance(&before, entry, verifier).map_err(|stop| FollowRefusal::Chain { version, stop })?;
    progress.replace(advanced);
    Ok(())
}

/// The version that follows the head, which a refusal names when the entry is not that version.
fn next_version(head: &PolicyHead) -> u64 {
    head.version().saturating_add(1)
}

/// Verifies `entry` by the admission rule of `policydoc.md`'s "The chain and the quorum" and holds it to what its
/// "Following the head" asks of the version after `from`, except the expiry. The checks run in the order that the spec
/// gives: 1 signature under the admin keys of `from` alone before any byte is read, then the signatures again under the
/// admin keys of `from` and of the entry together, then the tenant, the version, the `previous`, and the 3 counts of the
/// signers.
fn advance(
    from: &Stored<'_>,
    entry: &Entry<'_>,
    verifier: &dyn SecondVerifier,
) -> Result<Advanced, ChainStop> {
    let was = from.doc();
    let head_keys = was.admin_key_lines();
    let signed = Signed {
        verifier,
        namespace: policy::NAMESPACE,
        message: entry.document,
        signatures: &entry.signatures,
    };
    let admitted = signed.admitted(&head_keys).map_err(ChainStop::Signature)?;
    let policy = Policy::parse(policy::NAMESPACE, entry.document).map_err(ChainStop::Document)?;
    let next = policy.doc();
    let trusted = [head_keys, next.admin_key_lines()].concat();
    let signers = signed
        .verified_again(&trusted, &admitted)
        .map_err(ChainStop::Signature)?;
    if next.tenant != was.tenant {
        return Err(ChainStop::Tenant);
    }
    // Only the version after the head moves the walk, so every other standing is a version that is missing.
    match from.head().follow(next.version, next.previous.as_deref()) {
        Ok(Step::Next) => {}
        Err(Refusal::Chain(ChainFault::Previous)) => return Err(ChainStop::Previous),
        _ => return Err(ChainStop::Missing),
    }
    need(was, next).met_by(was, next, &signers)?;
    let head = PolicyHead::of_signed(next.version, entry.document);
    let changes = changed(was, next);
    let crossed = Crossed {
        version: next.version,
        hash: hash_text(head.hash()),
        change: changes.sentence,
        details: changes.details,
    };
    Ok(Advanced {
        head,
        policy,
        crossed,
    })
}

impl Progress<'_> {
    /// The entry becomes the baseline, and this helper no longer signed it.
    fn cross(&mut self, advanced: Advanced) {
        self.held = Some(Held {
            stored: Stored::verified(advanced.head, advanced.policy),
            origin: Origin::Followed,
        });
        self.moved = true;
        self.crossed.push(advanced.crossed);
    }

    /// Step 4's replacement: the entry becomes the baseline, and the version of this helper that it replaces is recorded
    /// so that the next approval can say that it was not published.
    fn replace(&mut self, advanced: Advanced) {
        self.replaced = self.held.as_ref().map(|held| Replaced {
            version: held.stored.head().version(),
            hash: hash_text(held.stored.head().hash()),
        });
        self.cross(advanced);
    }
}
