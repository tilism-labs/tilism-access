//! An entry (signer.md, "Notation"): a signed document and then 1 chunk that holds its armored signatures, as `follow`
//! and `sign-publish` read it. This is the 1 reader of a chunk of signatures and of the namespace that it names, and
//! `verify` is the 1 owner of both checks of its signatures.
//!
//! The reader reads lengths and each signature's armor for its namespace, and nothing is hashed or verified, so a chunk
//! that breaks a cap costs no more than the bytes read up to the break.

mod verify;

pub use verify::{SecondVerifier, Verdict};

pub(crate) use verify::{Signed, Verifier};

use crate::{sshsig, wire};

/// The most signatures that an entry holds, which is the cap of a list (sshsig.md, "Verifying a list of signatures").
pub(crate) const SIGNATURES: usize = 16;
/// The most signatures over a policy that the helper is asked to sign beside, so that its own signature fits the list
/// (signer.md, "The batches").
pub(crate) const POLICY_SIGNATURES: usize = SIGNATURES - 1;
/// The longest signature of an entry, which is what a reader that follows the chain fetches (signer.md, "`follow`").
const SIGNATURE_BYTES: usize = 16_384;

/// What breaks the chunk of signatures of an entry, which each caller answers as its own framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChunkFault {
    /// A length is cut short or runs past the end of the chunk.
    CutShort,
    /// The chunk holds no signature, or more than 16.
    Count,
    /// A signature is empty or longer than 16,384 bytes.
    Size,
    /// A signature names a namespace that the caller does not take, or its armor names none.
    Namespace,
    /// The signatures name more than 1 namespace.
    Mixed,
}

/// The signatures of `chunk`, which holds 1 to `cap` of them of 1 to 16,384 bytes each. It stops at the 1 after `cap`,
/// so the count is checked before the rest is read. An entry's chunk takes a cap of [`SIGNATURES`], and the chunk of a
/// policy's signatures that the helper signs beside takes one of [`POLICY_SIGNATURES`].
pub(crate) fn signatures(mut chunk: &[u8], cap: usize) -> Result<Vec<&[u8]>, ChunkFault> {
    let mut signatures = Vec::new();
    while !chunk.is_empty() {
        let signature = wire::read_string(&mut chunk).ok_or(ChunkFault::CutShort)?;
        if signatures.len() == cap {
            return Err(ChunkFault::Count);
        }
        if signature.is_empty() || signature.len() > SIGNATURE_BYTES {
            return Err(ChunkFault::Size);
        }
        signatures.push(signature);
    }
    if signatures.is_empty() {
        return Err(ChunkFault::Count);
    }
    Ok(signatures)
}

/// The 1 kind of document that the armor of every signature says, by `kind_of`, which gives `None` for a namespace that
/// the caller does not take. Each signature's namespace is held to `kind_of` before it is compared with the others, and a
/// signature whose armor says no namespace names none that a caller takes.
pub(crate) fn kind<K: Copy + PartialEq>(
    signatures: &[&[u8]],
    kind_of: impl Fn(&str) -> Option<K>,
) -> Result<K, ChunkFault> {
    let mut found = None;
    for armored in signatures {
        let namespace = sshsig::namespace_of(armored).map_err(|_| ChunkFault::Namespace)?;
        let kind = kind_of(&namespace).ok_or(ChunkFault::Namespace)?;
        if *found.get_or_insert(kind) != kind {
            return Err(ChunkFault::Mixed);
        }
    }
    found.ok_or(ChunkFault::Namespace)
}
