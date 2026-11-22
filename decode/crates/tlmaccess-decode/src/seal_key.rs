//! The seal key of a read key (policydoc.md, "The read key object"): the P-256 point that the owner's other devices
//! seal an invite's secret to.

use crate::base64;
use crate::key_line::{Curve, KeyFault, fingerprint_of};

/// An uncompressed P-256 point in its 1 spelling.
///
/// It has no equality of its own, because a seal key is compared with other seal keys and with the points of P-256
/// keys, and both comparisons are of [`SealKey::point`].
#[derive(Debug, Clone)]
pub struct SealKey {
    point: Vec<u8>,
}

impl SealKey {
    /// Parses `text` as the standard padded base64 of an uncompressed P-256 point that lies on the curve, with both
    /// coordinates below the prime. The text is then exactly 88 bytes, since the point is 65, and the point at infinity
    /// has no uncompressed form, so it is refused as a point of the wrong length.
    ///
    /// # Errors
    ///
    /// [`KeyFault::Base64`] for text that is not the 1 base64 of its bytes, and [`KeyFault::EcdsaPoint`] for bytes
    /// that are not an uncompressed point of P-256.
    pub fn parse(text: &str) -> Result<Self, KeyFault> {
        let bytes = base64::decode_canonical(text).ok_or(KeyFault::Base64)?;
        let point = Curve::P256.checked_point(&bytes)?.to_vec();
        Ok(Self { point })
    }

    /// The 65 bytes of the point: `0x04`, then the 2 coordinates of 32 bytes each. A P-256 read key has the same
    /// bytes in its [`KeyIdentity`](crate::KeyIdentity).
    #[must_use]
    pub fn point(&self) -> &[u8] {
        &self.point
    }

    /// The text that [`SealKey::parse`] read the key from, which is the 1 spelling of the point.
    #[must_use]
    pub fn text(&self) -> String {
        base64::encode(&self.point)
    }

    /// `SHA256:` and the unpadded base64 of the SHA-256 of the 65 bytes of [`SealKey::point`], spelled as the
    /// fingerprint of a key line is. A seal key has no wire form, so the hash is of the point alone.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        fingerprint_of(&self.point)
    }
}
