//! The documents that the Mac app gives back with the next document it asks to sign: the policy that it last signed,
//! and for each server the grants document that it holds as that server's base (see [`crate::BundleStore`]).

use std::marker::PhantomData;

use sha2::{Digest, Sha256};

use crate::canonical::Limits;
use crate::names::hash_text;
use crate::refusal::{ChainFault, Refusal, StoredFault};

/// The bytes of a SHA-256 digest.
pub(crate) const HASH_LEN: usize = 32;

mod sealed {
    pub trait Sealed {}
}

/// What a [`Head`] is the head of. It decides which refusal a fault of the stored document is, so that a policy and a
/// bundle are refused as what they are by 1 piece of code. Only [`OfPolicy`] and [`OfBundle`] implement it.
pub trait Kind: sealed::Sealed {
    /// The refusal of `fault`, for a stored document of this kind.
    fn stored(fault: StoredFault) -> Refusal;
}

/// The kind of a [`PolicyHead`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfPolicy {}

/// The kind of a [`BundleHead`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfBundle {}

impl sealed::Sealed for OfPolicy {}
impl sealed::Sealed for OfBundle {}

impl Kind for OfPolicy {
    fn stored(fault: StoredFault) -> Refusal {
        Refusal::StoredPolicy(fault)
    }
}

impl Kind for OfBundle {
    fn stored(fault: StoredFault) -> Refusal {
        Refusal::StoredBundle(fault)
    }
}

/// The policy that the app last signed.
pub type PolicyHead = Head<OfPolicy>;

/// The grants document that the app holds as the base of 1 server (see [`crate::BundleStore`]). It also says whether the
/// document is a delegated one, which its bytes cannot (see [`BundleHead::delegated`]).
pub type BundleHead = Head<OfBundle>;

/// Where a policy stands against the stored one, when it is no more than 1 version ahead of it (see
/// [`PolicyHead::follow`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    /// A lower version than the stored one.
    Behind,
    /// The stored document's version.
    Level,
    /// The version after the stored one, whose `previous` names the stored document.
    Next,
}

/// A document that was signed, with its version and the hash of its bytes: what the next document is described against,
/// and what the decoder gives back for the document it describes.
///
/// A head that comes from the app is not trusted: the decoder hashes the document again, reads it and checks its version
/// before it describes anything against it (see [`crate::Context::with_policy`] and [`crate::Context::with_bundles`]). A
/// head that the decoder gives back holds the bytes it described and the hash it computed of them, and nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head<K> {
    version: u64,
    hash: [u8; HASH_LEN],
    document: Vec<u8>,
    /// Only a [`BundleHead`] reads or sets it, and a policy head leaves it `false`.
    delegated: bool,
    kind: PhantomData<K>,
}

impl<K: Kind> Head<K> {
    /// A head from what the app stored: `version`, the SHA-256 digest `hash` of `document`, and `document` itself, which
    /// are the exact bytes that were signed.
    ///
    /// # Errors
    ///
    /// [`Refusal::StoredPolicy`] for a policy head and [`Refusal::StoredBundle`] for a bundle head, when `hash` is not 32
    /// bytes. Whether it is the hash of `document` is checked when the head is used.
    pub fn new(version: u64, hash: &[u8], document: Vec<u8>) -> Result<Self, Refusal> {
        let hash =
            <[u8; HASH_LEN]>::try_from(hash).map_err(|_| K::stored(StoredFault::HashLength))?;
        Ok(Self {
            version,
            hash,
            document,
            delegated: false,
            kind: PhantomData,
        })
    }

    /// The head of a document that the decoder has read, whose hash it computes itself. The decoder describes only what
    /// the owner's key signs, so a head of its own is never a delegated document.
    pub(crate) fn of_signed(version: u64, document: &[u8]) -> Self {
        Self {
            version,
            hash: Sha256::digest(document).into(),
            document: document.to_vec(),
            delegated: false,
            kind: PhantomData,
        }
    }

    /// Whether the document is no longer than a document may be and hashes to the hash. A baseline that is not would
    /// describe the wrong change. The length comes first because the app chose these bytes, and hashing them costs as
    /// much as they are long.
    pub(crate) fn check_document(&self) -> Result<(), StoredFault> {
        if self.document.len() > Limits::GRANTS.max_bytes {
            return Err(StoredFault::TooLarge);
        }
        if Sha256::digest(&self.document).as_slice() == self.hash.as_slice() {
            Ok(())
        } else {
            Err(StoredFault::HashMismatch)
        }
    }

    /// Whether the document, which has read as version `read`, is at the version that the head says.
    pub(crate) fn check_version(&self, read: u64) -> Result<(), StoredFault> {
        if read == self.version {
            Ok(())
        } else {
            Err(StoredFault::VersionMismatch)
        }
    }
}

impl PolicyHead {
    /// Where a policy at `version`, which writes `previous`, stands against this head. A version below the head's or the
    /// head's own is the app's to refuse (no-downgrade), so it is a [`Step`] and nothing here reads its `previous`.
    ///
    /// # Errors
    ///
    /// [`ChainFault::Gap`] for a version more than 1 after the head's, because a verifier checks it against a head that
    /// this machine never saw, and [`ChainFault::Previous`] for the next version that does not name this head's document.
    pub(crate) fn follow(&self, version: u64, previous: Option<&str>) -> Result<Step, Refusal> {
        match version.checked_sub(self.version) {
            None => Ok(Step::Behind),
            Some(0) => Ok(Step::Level),
            Some(1) if self.is_named_by(previous) => Ok(Step::Next),
            Some(1) => Err(Refusal::Chain(ChainFault::Previous)),
            Some(_) => Err(Refusal::Chain(ChainFault::Gap)),
        }
    }
}

impl BundleHead {
    /// The same head, marked as a delegated document or not. A head is an owner document until the app says otherwise.
    #[must_use]
    pub fn with_delegated(mut self, delegated: bool) -> Self {
        self.delegated = delegated;
        self
    }

    /// Whether the app took the document in under the namespace `tlmaccess-grants-delegated`, which it knows from the
    /// armor of the entry in `follow`'s step 6 (signer.md, "Bundles"). The bytes of a grants document do not say who
    /// signed them, so the decoder takes the app's word for it. It decides only whether a bundle that has this
    /// document's version and `previous` replaces it, so a wrong `true` can only make a description show less than a
    /// host would apply, and the app is the one that must set it from the armor and nothing else.
    #[must_use]
    pub fn delegated(&self) -> bool {
        self.delegated
    }
}

impl<K> Head<K> {
    /// Whether `previous`, which a document writes, is the hash of this head's document.
    pub(crate) fn is_named_by(&self, previous: Option<&str>) -> bool {
        previous == Some(hash_text(&self.hash).as_str())
    }

    /// The version that the document is at.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The SHA-256 digest of [`Head::document`].
    #[must_use]
    pub fn hash(&self) -> &[u8; HASH_LEN] {
        &self.hash
    }

    /// The canonical bytes of the document, exactly as they were signed.
    #[must_use]
    pub fn document(&self) -> &[u8] {
        &self.document
    }
}
