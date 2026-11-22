//! The check of 1 signature (sshsig.md, "Verifying 1 signature").

use super::blob::Blob;
use super::digest::{Digests, Hash};
use super::{Reason, namespace_text, scheme};
use crate::KeyLine;

/// Checks that `armored` is a good SSHSIG signature over `message` in `namespace` by 1 of `trusted`, and returns that
/// key. The checks run in the order of sshsig.md, and the first failure decides the reason:
///
/// 1. `namespace` follows the grammar, which is non-empty and made of ASCII letters, digits, `.`, `_` and `-`
///    (`Namespace`);
/// 2. the armor is well formed (`Armor`) and the blob parses (`Format`);
/// 3. the blob's namespace is `namespace` (`Namespace`);
/// 4. the blob's key is one of `trusted`, by its wire form, and never for being in the blob (`UntrustedKey`);
/// 5. the blob's hash algorithm is `sha256` or `sha512`, and only now is the message hashed (`HashAlgorithm`);
/// 6. the signature field fits the key (`SignatureAlgorithm`, `Format`, `UserPresence`);
/// 7. the signature verifies over what the blob commits to (`BadSignature`).
///
/// A signature by a key that nobody trusts costs a parse and a comparison, and no hash of the message. The message has
/// no size limit here, so the caller caps it by the cap of the object that it carries.
///
/// # Errors
///
/// Returns the [`Reason`] of the first check that fails.
pub fn verify<'k>(
    armored: &[u8],
    namespace: &str,
    message: &[u8],
    trusted: &'k [KeyLine],
) -> Result<&'k KeyLine, Reason> {
    require_grammar(namespace)?;
    let blob = Blob::read(armored)?;
    blob.in_namespace(namespace)?;
    let key = trusted_key(trusted, &blob.key).ok_or(Reason::UntrustedKey)?;
    check(&blob, key, &Digests::new(message))?;
    Ok(key)
}

/// Refuses a `namespace` that cannot be written into an `allowed_signers` file, which is the first check of a
/// signature and of a list alike.
pub(super) fn require_grammar(namespace: &str) -> Result<(), Reason> {
    if namespace_text(namespace.as_bytes()).is_some() {
        Ok(())
    } else {
        Err(Reason::Namespace)
    }
}

/// The key of `trusted` whose wire form is `wire`, if there is one. It compares bytes and parses nothing.
pub(super) fn trusted_key<'k>(trusted: &'k [KeyLine], wire: &[u8]) -> Option<&'k KeyLine> {
    trusted.iter().find(|key| key.wire() == wire)
}

/// Checks 5 to 7 of a blob that is for the namespace that the caller asked, and was made by the trusted key `key`.
pub(super) fn check(blob: &Blob, key: &KeyLine, digests: &Digests<'_>) -> Result<(), Reason> {
    let hash = Hash::from_name(&blob.hash).ok_or(Reason::HashAlgorithm)?;
    let data = blob.signed_data(hash, digests.of(hash));
    scheme::verify(key, &blob.signature, &data)
}
