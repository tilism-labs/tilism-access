//! The ECDSA signature of the `ecdsa-sha2-nistp*` keys and of `sk-ecdsa-sha2-nistp256@openssh.com` (sshsig.md, "ECDSA
//! signatures").

use p256::ecdsa::signature::Verifier;

use super::Reason;
use crate::Curve;
use crate::wire;

/// Reads the point and the signature as the types of 1 curve's crate and verifies the signature over `data` with the
/// hash of the curve: SHA-256 on P-256, SHA-384 on P-384 and SHA-512 on P-521. It gives `None` for a point or a
/// signature that the crate does not read, and for a signature that does not verify.
macro_rules! verify_on {
    ($curve:ident, $point:expr, $r_and_s:expr, $data:expr) => {
        $curve::ecdsa::VerifyingKey::from_sec1_bytes($point)
            .ok()
            .zip($curve::ecdsa::Signature::from_slice($r_and_s).ok())
            .and_then(|(key, signature)| key.verify($data, &signature).ok())
    };
}

/// Checks that `blob`, the signature bytes, is a signature over `data` by the key at `point`.
///
/// The blob is exactly 2 mpints, `r` then `s`, each in its shortest form, and nothing after them. That is checked
/// before the signature, so a blob that is not canonical is a `Format` and not a `BadSignature`. Both values must be
/// in `1..n`, which the crates check, and `s` is not held to the low half: the twin `(r, n - s)` of a signature is a
/// valid signature too (sshsig.md, "The armor").
pub(super) fn verify(curve: Curve, point: &[u8], blob: &[u8], data: &[u8]) -> Result<(), Reason> {
    let mut rest = blob;
    let r = read_integer(&mut rest)?;
    let s = read_integer(&mut rest)?;
    if !rest.is_empty() {
        return Err(Reason::Format);
    }
    let r_and_s = r
        .zip(s)
        .and_then(|(r, s)| fixed_width(r, s, curve.coordinate_len()))
        .ok_or(Reason::BadSignature)?;
    let verified = match curve {
        Curve::P256 => verify_on!(p256, point, &r_and_s, data),
        Curve::P384 => verify_on!(p384, point, &r_and_s, data),
        Curve::P521 => verify_on!(p521, point, &r_and_s, data),
    };
    verified.ok_or(Reason::BadSignature)
}

/// Reads 1 mpint (RFC 4251 section 5) and returns its magnitude without a leading zero byte, which is empty for zero,
/// or `None` for a negative integer, which no signature has and which only a verification can refuse. An integer that
/// is not in its shortest form is a `Format`: a leading zero byte that the sign does not need, which includes a zero
/// that is not the empty string, and a leading `0xff` byte that a negative integer does not need.
fn read_integer<'a>(rest: &mut &'a [u8]) -> Result<Option<&'a [u8]>, Reason> {
    let integer = wire::read_string(rest).ok_or(Reason::Format)?;
    match integer {
        [0, magnitude @ ..] if magnitude.first().copied().is_some_and(has_sign_bit) => {
            Ok(Some(magnitude))
        }
        [0, ..] => Err(Reason::Format),
        [0xff, next, ..] if has_sign_bit(*next) => Err(Reason::Format),
        [first, ..] if has_sign_bit(*first) => Ok(None),
        _ => Ok(Some(integer)),
    }
}

/// Whether a byte at the front of an mpint makes it negative.
const fn has_sign_bit(byte: u8) -> bool {
    byte & 0x80 != 0
}

/// `r` and `s` as big-endian numbers of `width` bytes each, one after the other, or `None` when either is wider than
/// that, which no value below the order of the curve is.
fn fixed_width(r: &[u8], s: &[u8], width: usize) -> Option<Vec<u8>> {
    let mut both = vec![0; 2 * width];
    let (r_field, s_field) = both.split_at_mut(width);
    right_align(r, r_field)?;
    right_align(s, s_field)?;
    Some(both)
}

/// Writes `value` at the end of `field`, which is zero before it.
fn right_align(value: &[u8], field: &mut [u8]) -> Option<()> {
    let start = field.len().checked_sub(value.len())?;
    field.get_mut(start..)?.copy_from_slice(value);
    Some(())
}
