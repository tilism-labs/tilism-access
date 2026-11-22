//! The signature field of a blob, and which check each key type gives it (sshsig.md, "The signature field" and "Keys,
//! signature formats and hash algorithms").

use sha2::{Digest, Sha256};

use super::{Reason, ecdsa, eddsa, pkcs1};
use crate::{KeyIdentity, KeyLine, KeyType, wire};

/// The bit of the flags byte that says the user touched the key (PROTOCOL.u2f). No other bit is read.
const USER_PRESENCE: u8 = 0x01;

/// The parts that every key type's signature field starts with, and what follows them.
struct Field<'a> {
    format: &'a [u8],
    signature: &'a [u8],
    rest: &'a [u8],
}

impl<'a> Field<'a> {
    fn read(field: &'a [u8]) -> Result<Self, Reason> {
        let mut rest = field;
        let format = wire::read_string(&mut rest).ok_or(Reason::Format)?;
        let signature = wire::read_string(&mut rest).ok_or(Reason::Format)?;
        Ok(Self {
            format,
            signature,
            rest,
        })
    }

    /// Refuses a field that has any byte after the signature bytes.
    fn nothing_after(&self) -> Result<(), Reason> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(Reason::Format)
        }
    }
}

/// Checks the signature field `field` of a blob, as the checks of sshsig.md run: the format must be the one that the
/// key's type requires, then the bytes after the signature bytes must be the ones its type has, then a FIDO signature
/// must have the user-presence flag, then the signature is verified over `data`.
///
/// `key` is a key that the caller trusts, so its type is one of the table, which is why no other type is refused here.
pub(super) fn verify(key: &KeyLine, field: &[u8], data: &[u8]) -> Result<(), Reason> {
    let field = Field::read(field)?;
    let key_type = key.key_type();
    if key_type == KeyType::Rsa {
        let hash = pkcs1::Hash::from_format(field.format).ok_or(Reason::SignatureAlgorithm)?;
        field.nothing_after()?;
        return pkcs1::verify(key, hash, field.signature, data);
    }
    if field.format != key_type.name().as_bytes() {
        return Err(Reason::SignatureAlgorithm);
    }
    if key_type.is_fido() {
        let trailer = Trailer::read(field.rest)?;
        trailer.require_presence()?;
        let data = trailer.fido_data(key, data)?;
        verify_curve(key, field.signature, &data)
    } else {
        field.nothing_after()?;
        verify_curve(key, field.signature, data)
    }
}

/// Checks the signature bytes of a key whose signature is on a curve, Ed25519 or ECDSA.
fn verify_curve(key: &KeyLine, signature: &[u8], data: &[u8]) -> Result<(), Reason> {
    match key.identity() {
        KeyIdentity::Ed25519(point) => eddsa::verify(point, signature, data),
        KeyIdentity::Ecdsa { curve, point } => ecdsa::verify(*curve, point, signature, data),
        KeyIdentity::Wire(_) => Err(Reason::SignatureAlgorithm),
    }
}

/// The bytes after the signature bytes of a FIDO signature, which are exactly the flags byte and the counter, a uint32.
/// They are signed data and are never returned to the caller, so a caller cannot use the counter to detect a cloned key
/// (sshsig.md, "FIDO keys").
struct Trailer {
    flags: u8,
    counter: [u8; 4],
}

impl Trailer {
    fn read(rest: &[u8]) -> Result<Self, Reason> {
        match *rest {
            [flags, a, b, c, d] => Ok(Self {
                flags,
                counter: [a, b, c, d],
            }),
            _ => Err(Reason::Format),
        }
    }

    /// Refuses a signature without the user-presence bit. Another bit, user verification included, does not stand in
    /// for it, and no other bit refuses.
    const fn require_presence(&self) -> Result<(), Reason> {
        if self.flags & USER_PRESENCE == 0 {
            Err(Reason::UserPresence)
        } else {
            Ok(())
        }
    }

    /// What a FIDO key signs in place of the signed data `data`: the SHA-256 of the application string, the flags, the
    /// counter and the SHA-256 of `data` (PROTOCOL.u2f).
    fn fido_data(&self, key: &KeyLine, data: &[u8]) -> Result<Vec<u8>, Reason> {
        let application = application(key).ok_or(Reason::BadSignature)?;
        let application_digest = Sha256::digest(application);
        let data_digest = Sha256::digest(data);
        let parts: [&[u8]; 4] = [
            application_digest.as_slice(),
            &[self.flags],
            &self.counter,
            data_digest.as_slice(),
        ];
        Ok(parts.concat())
    }
}

/// The application string that a FIDO key ends with, after the type and the key material. The key line parser has read
/// the whole key, so a key that has no application string does not exist, and the caller fails closed on `None`.
fn application(key: &KeyLine) -> Option<&[u8]> {
    // The type and the point of an Ed25519 key, or the type, the curve and the point of an ECDSA key.
    let before = match key.key_type() {
        KeyType::SkEd25519 => 2,
        KeyType::SkEcdsaP256 => 3,
        _ => return None,
    };
    let mut rest = key.wire();
    for _ in 0..before {
        wire::read_string(&mut rest)?;
    }
    wire::read_string(&mut rest)
}
