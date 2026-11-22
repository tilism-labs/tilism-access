//! The RSA signature of `ssh-rsa` keys: `RSASSA-PKCS1-v1_5` with SHA-256 or SHA-512 (sshsig.md, "Keys, signature
//! formats and hash algorithms").
//!
//! The `rsa` crate is used to verify with a public key, and never to sign or decrypt, so that nothing secret is computed
//! here. Its advisory RUSTSEC-2023-0071 is a timing leak of a private key, which release 0.10.0 patches.

use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::sha2::{Sha256, Sha512};
use rsa::signature::Verifier;
use rsa::{BoxedUint, PublicKey};

use super::Reason;
use crate::key_wire::{MAX_RSA_MODULUS_BITS, MIN_RSA_MODULUS_BITS};
use crate::{KeyLine, wire};

/// The hash of the signature, which the signature format names. It has nothing to do with the hash of the message
/// (sshsig.md, "What a signature commits to").
#[derive(Debug, Clone, Copy)]
pub(super) enum Hash {
    Sha256,
    Sha512,
}

impl Hash {
    /// The hash that `format` names, which is `None` for `ssh-rsa`, because that is RSA with SHA-1.
    pub(super) fn from_format(format: &[u8]) -> Option<Self> {
        match format {
            b"rsa-sha2-256" => Some(Self::Sha256),
            b"rsa-sha2-512" => Some(Self::Sha512),
            _ => None,
        }
    }
}

/// Checks that `blob`, the signature bytes, is a signature over `data` by the RSA key `key`.
///
/// The crate is told the bounds of a key line, 2,048 to 16,384 bits, in place of its own 1,024 to 8,192, so that it
/// accepts every key that `KeyLine` does and no other. A key that it refuses anyway is one that cannot be checked, which
/// sshsig.md says is a `BadSignature`. The signature has the length of the modulus and is below it, which the crate
/// checks.
pub(super) fn verify(key: &KeyLine, hash: Hash, blob: &[u8], data: &[u8]) -> Result<(), Reason> {
    let public = public_key(key).ok_or(Reason::BadSignature)?;
    let signature = Signature::from_bytes_with_max_len(blob, MAX_RSA_MODULUS_BITS / 8)
        .map_err(|_| Reason::BadSignature)?;
    let verified = match hash {
        Hash::Sha256 => VerifyingKey::<Sha256>::new(public).verify(data, &signature),
        Hash::Sha512 => VerifyingKey::<Sha512>::new(public).verify(data, &signature),
    };
    verified.map_err(|_| Reason::BadSignature)
}

/// The key of a key line: its wire form is the type, the exponent and the modulus, each a string, and a key line holds
/// them as positive mpints in their shortest form.
fn public_key(key: &KeyLine) -> Option<PublicKey> {
    let mut rest = key.wire();
    wire::read_string(&mut rest)?;
    let exponent = integer(wire::read_string(&mut rest)?);
    let modulus = integer(wire::read_string(&mut rest)?);
    PublicKey::new_with_size_limits(
        modulus,
        exponent,
        MIN_RSA_MODULUS_BITS..=MAX_RSA_MODULUS_BITS,
    )
    .ok()
}

/// The number that a positive mpint holds. The inputs are public, so the arithmetic need not run in constant time.
fn integer(mpint: &[u8]) -> BoxedUint {
    BoxedUint::from_be_slice_vartime(mpint.strip_prefix(&[0]).unwrap_or(mpint))
}
