//! Step 2 of `follow` for a helper that holds an anchor and no baseline (signer.md, "`follow`" and "Notation"): the first
//! policy entry becomes the first baseline when it is the policy that the anchor names.
//!
//! The entry's signatures are not verified. The owner carried the anchor's hash by hand in the device token, so bytes
//! that hash to it are authenticated by that hash, which is policydoc.md's rule for bytes whose hash a reader already
//! trusts, and the inviting device verified that head before it wrote the token. The hash is checked before the bytes are
//! decoded, so nothing is read from bytes that the owner did not carry.

use std::fmt;

use sha2::{Digest, Sha256};

use super::chain::Held;
use super::frame::Entry;
use super::refusal::{AnchorStop, FollowRefusal};
use super::{Origin, Progress};
use crate::head::{HASH_LEN, PolicyHead};
use crate::names::{check_tenant_uuid, hash_text};
use crate::policy::{self, Policy, Stored};

/// A helper's anchor: the tenant, the version and the hash of the policy that a device token names, which the helper read
/// from the owner itself and holds while it has no baseline (signer.md, "Notation").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    tenant: String,
    version: u64,
    hash: [u8; HASH_LEN],
}

/// Why the values that the app gives are not an anchor that a device token spells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorFault {
    /// The tenant is not a UUID of 36 bytes in lower case, the grammar of the token's `TENANT` and of every tenant
    /// that the decoder compares it with.
    Tenant,
    /// The hash is not the 32 bytes of a SHA-256 digest.
    HashLength,
}

impl fmt::Display for AnchorFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tenant => "its tenant is not a UUID of 36 bytes in lower case",
            Self::HashLength => "its hash is not 32 bytes",
        })
    }
}

impl Anchor {
    /// The anchor of the token's `TENANT`, `VERSION` and the 32 bytes that its `HASH` spells after `sha256:`.
    ///
    /// # Errors
    ///
    /// [`AnchorFault::Tenant`] when `tenant` is not in the tenant grammar, and [`AnchorFault::HashLength`] when `hash`
    /// is not 32 bytes. The version is compared with the policy, so a token reader's mistake in it refuses the first
    /// entry and never takes another policy.
    pub fn new(tenant: &str, version: u64, hash: &[u8]) -> Result<Self, AnchorFault> {
        check_tenant_uuid(tenant).map_err(|_| AnchorFault::Tenant)?;
        let hash = <[u8; HASH_LEN]>::try_from(hash).map_err(|_| AnchorFault::HashLength)?;
        Ok(Self {
            tenant: tenant.to_owned(),
            version,
            hash,
        })
    }

    #[must_use]
    pub fn tenant(&self) -> &str {
        &self.tenant
    }

    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The SHA-256 digest of the policy that the anchor names.
    #[must_use]
    pub fn hash(&self) -> &[u8; HASH_LEN] {
        &self.hash
    }

    /// The answer of a helper that holds this anchor and no baseline, `anchor <version> <hash>`.
    pub(super) fn answer(&self) -> String {
        format!("anchor {} {}", self.version, hash_text(&self.hash))
    }
}

/// Takes `first`, the first policy entry of the request, as the baseline when its bytes hash to the anchor's hash and it
/// is a policy at the anchor's version for the anchor's tenant, or `None` when the request has no policy entry. The
/// baseline is one that `follow` took, so `forget-first-publish` never clears it.
pub(super) fn take(
    progress: &mut Progress<'_>,
    anchor: &Anchor,
    first: Option<&Entry<'_>>,
) -> Result<(), FollowRefusal> {
    let refuse = |stop| FollowRefusal::Anchor {
        version: anchor.version,
        stop,
    };
    let entry = first.ok_or_else(|| refuse(AnchorStop::Missing))?;
    if Sha256::digest(entry.document).as_slice() != anchor.hash.as_slice() {
        return Err(refuse(AnchorStop::Hash));
    }
    let policy = Policy::parse(policy::NAMESPACE, entry.document)
        .map_err(|fault| refuse(AnchorStop::Document(fault)))?;
    let doc = policy.doc();
    if doc.version != anchor.version {
        return Err(refuse(AnchorStop::Version));
    }
    if doc.tenant != anchor.tenant {
        return Err(refuse(AnchorStop::Tenant));
    }
    let head = PolicyHead::of_signed(doc.version, entry.document);
    progress.held = Some(Held {
        stored: Stored::verified(head, policy),
        origin: Origin::Followed,
    });
    progress.moved = true;
    Ok(())
}
