//! The Ed25519 signature of `ssh-ed25519` and `sk-ssh-ed25519@openssh.com` keys (sshsig.md, "Ed25519 signatures").

use ed25519_dalek::{Signature, VerifyingKey};

use super::Reason;

/// Checks that `blob`, the signature bytes, is a signature over `data` by the key at `point`.
///
/// `verify_strict` is the check that refuses a scalar `s` that is not below the group order, because a signature then
/// has no second encoding with `s` plus the order, and it refuses a key or a commitment of small order, which would
/// let a signature cover every message. Go's verifier takes those 2 and this one refuses them, which only ever makes
/// it refuse more. The scalar check is the one that sshsig.md requires, and it is the library's: the feature
/// `legacy_compatibility` of `ed25519-dalek` would drop it, so the corpus case `refusal-ed25519-s-plus-group-order`
/// is what holds it.
pub(super) fn verify(point: &[u8; 32], blob: &[u8], data: &[u8]) -> Result<(), Reason> {
    VerifyingKey::from_bytes(point)
        .ok()
        .zip(Signature::from_slice(blob).ok())
        .and_then(|(key, signature)| key.verify_strict(data, &signature).ok())
        .ok_or(Reason::BadSignature)
}
