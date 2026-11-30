//! The wire form of the key types of a key line (sshsig.md, "Keys, signature formats and hash algorithms"), read with
//! the checks that the parser of the Go core makes, so that a key which `ssh.ParsePublicKey` reads is read here too.

use crate::key_line::{Curve, KeyFault, KeyIdentity, KeyType};
use crate::wire::read_string;

/// The fewest bits of an RSA modulus. OpenSSH refuses a smaller one at load.
pub(crate) const MIN_RSA_MODULUS_BITS: usize = 2048;
/// The most bits of an RSA modulus: the parser of Go refuses a larger one. A key line holds about 5,900 bits at most,
/// so only the key of a host certificate, which has no line of its own, can reach it.
pub(crate) const MAX_RSA_MODULUS_BITS: usize = 16_384;
/// The most bytes of an RSA exponent: the parser of Go refuses one of more than 24 bits.
const MAX_RSA_EXPONENT_LEN: usize = 3;

/// Reads `blob` as the wire form of a key of `key_type`, with nothing left over, and returns the key's identity.
pub(crate) fn identity(key_type: KeyType, blob: &[u8]) -> Result<KeyIdentity, KeyFault> {
    let mut rest = blob;
    if read_string(&mut rest).ok_or(KeyFault::Truncated)? != key_type.name().as_bytes() {
        return Err(KeyFault::TypeMismatch);
    }
    let own_identity = read_fields(key_type, &mut rest)?;
    if rest.is_empty() {
        Ok(own_identity.unwrap_or_else(|| KeyIdentity::Wire(blob.to_vec())))
    } else {
        Err(KeyFault::TrailingBytes)
    }
}

/// Reads the fields of a key of `key_type` that follow its type string, which is how a certificate holds the key it
/// certifies, with the checks of [`identity`]. It moves `rest` past them and returns them.
pub(crate) fn fields<'a>(key_type: KeyType, rest: &mut &'a [u8]) -> Result<&'a [u8], KeyFault> {
    let start = *rest;
    read_fields(key_type, rest)?;
    let (read, _) = start
        .split_at_checked(start.len() - rest.len())
        .ok_or(KeyFault::Truncated)?;
    Ok(read)
}

/// Reads and checks the fields that follow the type string. It returns the identity that the fields give, which is
/// `None` for the types whose identity is their whole wire form, so that only the caller who holds the type string has
/// it.
fn read_fields(key_type: KeyType, rest: &mut &[u8]) -> Result<Option<KeyIdentity>, KeyFault> {
    // Every type is named, so that a type added later does not compile until it is read here. A FIDO key reads like its
    // twin up to its application string.
    let identity = match key_type {
        KeyType::Rsa => {
            check_rsa(rest)?;
            None
        }
        KeyType::Ed25519 | KeyType::SkEd25519 => Some(KeyIdentity::Ed25519(ed25519_point(rest)?)),
        KeyType::EcdsaP256 | KeyType::SkEcdsaP256 => Some(ecdsa(Curve::P256, rest)?),
        KeyType::EcdsaP384 => Some(ecdsa(Curve::P384, rest)?),
        KeyType::EcdsaP521 => Some(ecdsa(Curve::P521, rest)?),
    };
    if key_type.is_fido() {
        // The application string, which is not part of a key's identity. Go reads any bytes, but sshd reads a C
        // string: it refuses a NUL before the last byte and drops one at the end, which changes the key it hashes.
        let application = read_string(rest).ok_or(KeyFault::Truncated)?;
        if application.contains(&0) {
            return Err(KeyFault::FidoApplication);
        }
    }
    Ok(identity)
}

fn ed25519_point(rest: &mut &[u8]) -> Result<[u8; 32], KeyFault> {
    let point = read_string(rest).ok_or(KeyFault::Truncated)?;
    point.try_into().map_err(|_| KeyFault::Ed25519Length)
}

fn ecdsa(curve: Curve, rest: &mut &[u8]) -> Result<KeyIdentity, KeyFault> {
    if read_string(rest).ok_or(KeyFault::Truncated)? != curve.name().as_bytes() {
        return Err(KeyFault::EcdsaCurve);
    }
    let point = curve.checked_point(read_string(rest).ok_or(KeyFault::Truncated)?)?;
    check_coordinates(curve, point)?;
    Ok(KeyIdentity::Ecdsa {
        curve,
        point: point.to_vec(),
    })
}

/// Holds each coordinate of the uncompressed `point` of a key to the checks that `sshkey_ec_validate_public` makes
/// in OpenSSH 10.2 and earlier: more bits than half of the curve order's, and below the order minus 1. A seal key's
/// point is not an SSH key, so [`Curve::checked_point`] leaves this out and only a key's wire form takes it.
fn check_coordinates(curve: Curve, point: &[u8]) -> Result<(), KeyFault> {
    let len = curve.coordinate_len();
    let limit = curve.order_minus_one();
    let half_bits = curve.order_bits() / 2;
    let coordinates = point.get(1..).ok_or(KeyFault::EcdsaPoint)?;
    for coordinate in coordinates.chunks_exact(len) {
        if bit_length(trim_leading_zeros(coordinate)) <= half_bits || coordinate >= limit {
            return Err(KeyFault::EcdsaCoordinate);
        }
    }
    Ok(())
}

/// `bytes` without its leading zero bytes, which is how [`bit_length`] takes a magnitude.
fn trim_leading_zeros(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    bytes.get(start..).unwrap_or_default()
}

/// Reads the exponent and the modulus of an RSA key, which are held to minimal integers (so the blob is what encoding
/// the key writes), a positive modulus of 2,048 to 16,384 bits and an exponent that Go reads.
fn check_rsa(rest: &mut &[u8]) -> Result<(), KeyFault> {
    let exponent = read_string(rest).ok_or(KeyFault::Truncated)?;
    let modulus = read_string(rest).ok_or(KeyFault::Truncated)?;
    let exponent = magnitude(exponent, KeyFault::RsaExponent)?;
    let modulus = magnitude(modulus, KeyFault::RsaNegativeModulus)?;
    let bits = bit_length(modulus);
    if bits < MIN_RSA_MODULUS_BITS {
        return Err(KeyFault::RsaModulusTooSmall);
    }
    if bits > MAX_RSA_MODULUS_BITS {
        return Err(KeyFault::RsaModulusTooLarge);
    }
    if exponent.len() > MAX_RSA_EXPONENT_LEN {
        return Err(KeyFault::RsaExponent);
    }
    let value = exponent
        .iter()
        .fold(0_u32, |value, byte| (value << 8) | u32::from(*byte));
    if value < 3 || value.is_multiple_of(2) {
        return Err(KeyFault::RsaExponent);
    }
    Ok(())
}

/// The number of bits of `magnitude`, which has no leading zero byte.
fn bit_length(magnitude: &[u8]) -> usize {
    magnitude.split_first().map_or(0, |(first, tail)| {
        let top = usize::try_from(u8::BITS - first.leading_zeros()).unwrap_or_default();
        tail.len() * 8 + top
    })
}

/// The bytes of a non-negative `mpint` without its sign byte. It refuses a negative one with `negative`, and a zero
/// byte that the integer does not need with [`KeyFault::RsaNotMinimal`]. Zero is the empty string.
fn magnitude(mpint: &[u8], negative: KeyFault) -> Result<&[u8], KeyFault> {
    match mpint.split_first() {
        Some((first, _)) if first & 0x80 != 0 => Err(negative),
        Some((0, rest)) => match rest.first() {
            Some(next) if next & 0x80 != 0 => Ok(rest),
            _ => Err(KeyFault::RsaNotMinimal),
        },
        _ => Ok(mpint),
    }
}
