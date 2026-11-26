//! Hashes and the pins of services (policydoc.md, "Grammars" and "The services object").

use sha2::{Digest, Sha256};

use super::identifier::is_lower_hex;
use super::{NameFault, ok_if};
use crate::canonical::hex_digit;
use crate::head::HASH_LEN;
use crate::text::Text;

const HASH_PREFIX: &str = "sha256:";
const CA_PIN_PREFIX: &str = "ca-sha256:";
/// The digits of a SHA-256 digest, 2 for each of its 32 bytes.
const DIGEST_DIGITS: usize = 64;

/// Whether `digits` is exactly the 64 lower-case hexadecimal digits of a SHA-256 digest.
pub(crate) fn is_digest(digits: &str) -> bool {
    digits.len() == DIGEST_DIGITS && is_lower_hex(digits)
}

/// Checks a hash: `sha256:` and exactly 64 lower-case hexadecimal digits.
///
/// # Errors
///
/// [`NameFault::Hash`].
pub fn check_hash(hash: &str) -> Result<(), NameFault> {
    ok_if(
        hash.strip_prefix(HASH_PREFIX).is_some_and(is_digest),
        NameFault::Hash,
    )
}

/// The 32 bytes that `digits` spells when [`is_digest`] accepts it, and `None` otherwise.
pub(crate) fn digest_bytes(digits: &str) -> Option<[u8; HASH_LEN]> {
    if digits.len() != DIGEST_DIGITS {
        return None;
    }
    let mut digest = [0; HASH_LEN];
    for (byte, pair) in digest.iter_mut().zip(digits.as_bytes().as_chunks::<2>().0) {
        *byte = hex_digit(pair[0])? << 4 | hex_digit(pair[1])?;
    }
    Some(digest)
}

/// The 32 bytes that `hash` spells after `sha256:` when [`check_hash`] accepts it, and `None` otherwise.
pub(crate) fn hash_digest(hash: &str) -> Option<[u8; HASH_LEN]> {
    hash.strip_prefix(HASH_PREFIX).and_then(digest_bytes)
}

/// The hash that `digest` is written as in a document: `sha256:` and its lower-case hexadecimal digits, which is the
/// 1 text that [`check_hash`] accepts for it. A `previous` is the hash of the bytes of the document it follows.
pub(crate) fn hash_text(digest: &[u8]) -> String {
    format!("{HASH_PREFIX}{}", Text::hex(digest).as_str())
}

/// What a pin holds the hash of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinKind {
    /// `sha256:`, the hash of the service's own certificate in DER form. It comes with no root.
    Leaf,
    /// `ca-sha256:`, the hash of the DER form of the root that signs the service's certificate. It comes with that
    /// root.
    Ca,
}

impl PinKind {
    /// The pin that a certificate whose DER form is `der` has under this kind: the prefix, and the lower-case
    /// hexadecimal of the SHA-256 of `der`.
    #[must_use]
    pub fn pin_of(self, der: &[u8]) -> String {
        let prefix = match self {
            Self::Leaf => HASH_PREFIX,
            Self::Ca => CA_PIN_PREFIX,
        };
        format!("{prefix}{}", Text::hex(&Sha256::digest(der)).as_str())
    }
}

/// Checks a pin: `sha256:` or `ca-sha256:` and exactly 64 lower-case hexadecimal digits. The kind is returned because
/// whether a root must come with the pin, or must not, follows from it.
///
/// # Errors
///
/// [`NameFault::Pin`].
pub fn check_pin(pin: &str) -> Result<PinKind, NameFault> {
    let (kind, digits) = if let Some(digits) = pin.strip_prefix(HASH_PREFIX) {
        (PinKind::Leaf, digits)
    } else if let Some(digits) = pin.strip_prefix(CA_PIN_PREFIX) {
        (PinKind::Ca, digits)
    } else {
        return Err(NameFault::Pin);
    };
    ok_if(is_digest(digits), NameFault::Pin).map(|()| kind)
}
