//! The key lines of grants and policy documents, and of revocation records: 1 OpenSSH public key written the 1 way
//! (bundle.md and policydoc.md, "Key lines").
//!
//! [`KeyLine::parse`] is the 1 owner of what makes a text a key line. It accepts what `names.KeyLine` of the Go core
//! accepts and refuses what it refuses, so a document that one implementation reads is read by the other, and it
//! gives each key the identity and the fingerprint that the rest of the decoder compares keys by. An ECDSA point has to
//! lie on its curve, as Go requires.

use std::fmt;

use sha2::{Digest, Sha256};

use crate::wire::read_string;
use crate::{base64, key_wire, text};

/// The longest key line, comment included.
const MAX_LINE: usize = 1024;

/// The key types a key line may have (sshsig.md, "Keys, signature formats and hash algorithms"). Every other type is
/// refused, because OpenSSH on a host must be able to load the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyType {
    Ed25519,
    SkEd25519,
    EcdsaP256,
    EcdsaP384,
    EcdsaP521,
    SkEcdsaP256,
    Rsa,
}

impl KeyType {
    const ALL: [Self; 7] = [
        Self::Ed25519,
        Self::SkEd25519,
        Self::EcdsaP256,
        Self::EcdsaP384,
        Self::EcdsaP521,
        Self::SkEcdsaP256,
        Self::Rsa,
    ];

    /// The name that starts a key line and its wire form.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ssh-ed25519",
            Self::SkEd25519 => "sk-ssh-ed25519@openssh.com",
            Self::EcdsaP256 => "ecdsa-sha2-nistp256",
            Self::EcdsaP384 => "ecdsa-sha2-nistp384",
            Self::EcdsaP521 => "ecdsa-sha2-nistp521",
            Self::SkEcdsaP256 => "sk-ecdsa-sha2-nistp256@openssh.com",
            Self::Rsa => "ssh-rsa",
        }
    }

    pub(crate) fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == name)
    }

    /// The name that starts the wire form of a certificate for a key of this type (PROTOCOL.certkeys).
    pub(crate) const fn certificate_name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ssh-ed25519-cert-v01@openssh.com",
            Self::SkEd25519 => "sk-ssh-ed25519-cert-v01@openssh.com",
            Self::EcdsaP256 => "ecdsa-sha2-nistp256-cert-v01@openssh.com",
            Self::EcdsaP384 => "ecdsa-sha2-nistp384-cert-v01@openssh.com",
            Self::EcdsaP521 => "ecdsa-sha2-nistp521-cert-v01@openssh.com",
            Self::SkEcdsaP256 => "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
            Self::Rsa => "ssh-rsa-cert-v01@openssh.com",
        }
    }

    /// The key type that a certificate whose wire form starts with `name` certifies.
    pub(crate) fn from_certificate_name(name: &[u8]) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.certificate_name().as_bytes() == name)
    }

    /// The longest wire form of a key of this type that a key line holds: the base64 of the wire form is padded to a
    /// multiple of 4 characters and follows the type name and 1 space inside [`MAX_LINE`] bytes (762 bytes for RSA).
    /// A key that the certificate of a signing request holds has no line, so it is held to this length too. A host
    /// certificate's key is held to the length of the line that holds the certificate instead (see
    /// [`KeyLine::from_certified_fields`]).
    const fn max_wire(self) -> usize {
        (MAX_LINE - self.name().len() - 1) / 4 * 3
    }

    /// A FIDO key ends its wire form with an application string.
    pub(crate) const fn is_fido(self) -> bool {
        matches!(self, Self::SkEd25519 | Self::SkEcdsaP256)
    }
}

/// The curves of the ECDSA keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Curve {
    P256,
    P384,
    P521,
}

impl Curve {
    /// The curve's name inside the wire form, which RFC 5656 takes from the key type.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::P256 => "nistp256",
            Self::P384 => "nistp384",
            Self::P521 => "nistp521",
        }
    }

    /// The length of a coordinate: the byte length of the curve's prime.
    pub(crate) const fn coordinate_len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }

    /// Returns `bytes` if they are an uncompressed point of this curve, in the shape that `elliptic.Unmarshal` of Go
    /// reads: the byte `0x04` and 2 coordinates of [`Curve::coordinate_len`] bytes, which are below the curve's prime
    /// and satisfy its equation.
    ///
    /// The curve's crate (`p256`, `p384` or `p521`) owns the last 2 rules, as `crypto/elliptic` of Go does, so that every
    /// key type gets the same check. The one on the prime is also what keeps a key to 1 spelling: a P-521 coordinate has 7 bits
    /// to spare, so `04 || X+p || Y` would otherwise spell every key a second time, with a second identity. The point
    /// at infinity has no uncompressed form, so it is refused as a point of the wrong length. The inputs are public, so
    /// the crates' arithmetic need not run in constant time.
    pub(crate) fn checked_point(self, bytes: &[u8]) -> Result<&[u8], KeyFault> {
        let is_uncompressed =
            bytes.first() == Some(&0x04) && bytes.len() == 1 + 2 * self.coordinate_len();
        if is_uncompressed && self.is_on_curve(bytes) {
            Ok(bytes)
        } else {
            Err(KeyFault::EcdsaPoint)
        }
    }

    /// The number of bits of the curve's group order.
    pub(crate) const fn order_bits(self) -> usize {
        match self {
            Self::P256 => 256,
            Self::P384 => 384,
            Self::P521 => 521,
        }
    }

    /// The curve's group order minus 1, big-endian at [`Curve::coordinate_len`].
    pub(crate) const fn order_minus_one(self) -> &'static [u8] {
        match self {
            Self::P256 => &P256_ORDER_MINUS_1,
            Self::P384 => &P384_ORDER_MINUS_1,
            Self::P521 => &P521_ORDER_MINUS_1,
        }
    }

    /// Whether the crate of the curve reads `point` as a public key, which it refuses for a coordinate that is not
    /// below the prime, a point off the curve and the point at infinity.
    fn is_on_curve(self, point: &[u8]) -> bool {
        match self {
            Self::P256 => p256::PublicKey::from_sec1_bytes(point).is_ok(),
            Self::P384 => p384::PublicKey::from_sec1_bytes(point).is_ok(),
            Self::P521 => p521::PublicKey::from_sec1_bytes(point).is_ok(),
        }
    }
}

/// Each curve's group order minus 1, big-endian at the curve's coordinate length, from the orders of Go's
/// `crypto/elliptic`. OpenSSH 10.2 and earlier refuse a point whose coordinate is not below it.
const P256_ORDER_MINUS_1: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x50,
];
const P384_ORDER_MINUS_1: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x72,
];
const P521_ORDER_MINUS_1: [u8; 66] = [
    0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xfa, 0x51, 0x86, 0x87, 0x83, 0xbf, 0x2f, 0x96, 0x6b, 0x7f, 0xcc, 0x01, 0x48, 0xf7, 0x09,
    0xa5, 0xd0, 0x3b, 0xb5, 0xc9, 0xb8, 0x89, 0x9c, 0x47, 0xae, 0xbb, 0x6f, 0xb7, 0x1e, 0x91, 0x38,
    0x64, 0x08,
];

/// Who holds the secret of a key (policydoc.md, "Key lines"; sshsig.md, "Verifying a list of signatures"). 2 keys with
/// 1 identity are 1 key everywhere a document counts keys or signers, so a key and its FIDO twin are equal here, and
/// the application string of a FIDO key is not part of it.
///
/// It has the same equality as `sshsig.SecretID` of the Go core.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum KeyIdentity {
    /// An Ed25519 key or its FIDO twin, by the public point.
    Ed25519([u8; 32]),
    /// An ECDSA key by its curve and point. On P-256 it is also the FIDO twin of the key.
    Ecdsa { curve: Curve, point: Vec<u8> },
    /// A key of any other type, by its whole wire form.
    Wire(Vec<u8>),
}

/// Why a text is not a key line. The variants carry no text of the input, so a refusal that shows 1 cannot be spoofed.
/// A document reader reports every variant as the 1 reason `Key`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyFault {
    /// More than 1,024 bytes, or a wire form of more than a line of 1,024 bytes holds for the key's type.
    TooLong,
    /// A byte outside 0x20 to 0x7e, or a quote or a comma.
    Character,
    /// Not the key type, 1 space, the base64 and optionally 1 space and a comment, with a comment that is not empty and
    /// has no space at either end.
    Spelling,
    /// A key type that a key line may not have, which includes a certificate.
    UnknownType,
    /// The base64 is not the text that encoding its bytes writes.
    Base64,
    /// A field of the wire form is cut short.
    Truncated,
    /// The wire form starts with a type other than the one the line names.
    TypeMismatch,
    /// Bytes remain after the key.
    TrailingBytes,
    /// An Ed25519 point of other than 32 bytes.
    Ed25519Length,
    /// An ECDSA curve name that is not the curve of the key type.
    EcdsaCurve,
    /// An ECDSA point that is not an uncompressed point of its curve, which includes a coordinate that is not below the
    /// curve's prime and a point that does not lie on the curve.
    EcdsaPoint,
    /// An ECDSA point of a key with a coordinate of no more than half the bits of the curve's order, or not below the
    /// order minus 1, which OpenSSH 10.2 and earlier refuse when they load a key.
    EcdsaCoordinate,
    /// A FIDO key whose application string holds a NUL byte, which sshd reads as a C string and refuses or cuts.
    FidoApplication,
    /// An RSA integer with a redundant leading zero byte, or a zero written as 1 byte.
    RsaNotMinimal,
    /// An RSA modulus that is negative.
    RsaNegativeModulus,
    /// An RSA modulus of fewer than 2,048 bits.
    RsaModulusTooSmall,
    /// An RSA modulus of more than 16,384 bits, which Go's parser refuses. A key line is too short to hold one, so only
    /// a certified key can have it.
    RsaModulusTooLarge,
    /// An RSA exponent that is negative, even, under 3 or over 24 bits, which are the bounds of Go's parser.
    RsaExponent,
}

impl fmt::Display for KeyFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLong => {
                "the key line is longer than 1,024 bytes, or the key is longer than a line holds"
            }
            Self::Character => "the key line has a byte outside 0x20 to 0x7e, a quote or a comma",
            Self::Spelling => "the key line is not spelled as type, 1 space, base64 and a comment",
            Self::UnknownType => "the key type is not one that a key line may have",
            Self::Base64 => "the base64 is not the text that its bytes encode to",
            Self::Truncated => "a field of the key is cut short",
            Self::TypeMismatch => "the type inside the key is not the one the line names",
            Self::TrailingBytes => "bytes remain after the key",
            Self::Ed25519Length => "an Ed25519 point is not 32 bytes",
            Self::EcdsaCurve => "the ECDSA curve is not the one of the key type",
            Self::EcdsaPoint => "the ECDSA point is not an uncompressed point of its curve",
            Self::EcdsaCoordinate => "a coordinate of the ECDSA point is one that OpenSSH refuses",
            Self::FidoApplication => "the FIDO application holds a NUL byte",
            Self::RsaNotMinimal => "an RSA integer is not written in its fewest bytes",
            Self::RsaNegativeModulus => "the RSA modulus is negative",
            Self::RsaModulusTooSmall => "the RSA modulus has fewer than 2,048 bits",
            Self::RsaModulusTooLarge => "the RSA modulus has more than 16,384 bits",
            Self::RsaExponent => "the RSA exponent is not an odd number from 3 to 2^24 - 1",
        })
    }
}

impl std::error::Error for KeyFault {}

/// The 3 parts of a key line, or of a certificate line, which have the same spelling: the type name, 1 space, the base64
/// and optionally 1 space and a comment.
pub(crate) struct LineParts<'a> {
    pub(crate) type_name: &'a str,
    pub(crate) encoded: &'a str,
    pub(crate) comment: Option<&'a str>,
}

impl<'a> LineParts<'a> {
    /// Splits `line` into its parts, after holding it to printable ASCII with no quote and no comma, which a line
    /// break, an option or a second line would need, and to the spelling of 1 space between the parts, no space at
    /// either end and a comment that is not empty. The length of the line is the caller's rule, because a key line and a
    /// certificate line have different bounds.
    pub(crate) fn split(line: &'a str) -> Result<Self, KeyFault> {
        if !text::is_printable_ascii(line) || line.contains(['"', ',']) {
            return Err(KeyFault::Character);
        }
        let (type_name, rest) = line.split_once(' ').ok_or(KeyFault::Spelling)?;
        let (encoded, comment) = rest
            .split_once(' ')
            .map_or((rest, None), |(encoded, comment)| (encoded, Some(comment)));
        let comment_is_spelled = |comment: &str| {
            !comment.is_empty() && !comment.starts_with(' ') && !comment.ends_with(' ')
        };
        if type_name.is_empty() || encoded.is_empty() || !comment.is_none_or(comment_is_spelled) {
            return Err(KeyFault::Spelling);
        }
        Ok(Self {
            type_name,
            encoded,
            comment,
        })
    }
}

/// 1 public key, read from a key line that is spelled the 1 way.
///
/// It has no equality, because no 1 comparison of 2 lines is right for every rule. A key and its FIDO twin differ in
/// type and wire form but are 1 key, and 1 key with 2 comments is 1 key. A rule that counts keys, such as "no key
/// twice" in a bundle, finds duplicates through [`KeyLine::identity`].
///
/// ```compile_fail
/// use tlmaccess_decode::KeyLine;
///
/// fn same(a: &KeyLine, b: &KeyLine) -> bool {
///     a == b
/// }
/// ```
#[derive(Debug, Clone)]
pub struct KeyLine {
    key_type: KeyType,
    wire: Vec<u8>,
    identity: KeyIdentity,
    comment: Option<String>,
}

impl KeyLine {
    /// Parses `line` as exactly 1 public key.
    ///
    /// The line is at most 1,024 bytes of printable ASCII with no quote and no comma. It is the key type, 1 space, the
    /// canonical padded base64 of the key and optionally 1 space and a comment, which is not empty and has no space at
    /// either end. The key is in the SSH wire form of its type with nothing left over, and an RSA key has minimal
    /// positive integers, a modulus of at least 2,048 bits and an odd exponent from 3 to 2^24 - 1. An ECDSA key has the
    /// curve of its type and an uncompressed point of that curve's length that lies on the curve, with both
    /// coordinates below its prime.
    ///
    /// # Errors
    ///
    /// Returns the [`KeyFault`] of the first rule the line breaks.
    pub fn parse(line: &str) -> Result<Self, KeyFault> {
        if line.len() > MAX_LINE {
            return Err(KeyFault::TooLong);
        }
        let parts = LineParts::split(line)?;
        let key_type = KeyType::from_name(parts.type_name).ok_or(KeyFault::UnknownType)?;
        let wire = base64::decode_canonical(parts.encoded).ok_or(KeyFault::Base64)?;
        let identity = key_wire::identity(key_type, &wire)?;
        Ok(Self {
            key_type,
            wire,
            identity,
            comment: parts.comment.map(str::to_owned),
        })
    }

    /// The key whose wire form is `wire`, which names its own type, read with the checks of [`KeyLine::parse`]. It is
    /// how a certificate holds the key that signed it.
    pub(crate) fn from_wire(wire: &[u8]) -> Result<Self, KeyFault> {
        Self::from_wire_within(wire, None)
    }

    /// [`KeyLine::from_wire`] with the longest wire form `cap` instead of the one that a key line holds for the key's
    /// type, if there is a `cap`.
    fn from_wire_within(wire: &[u8], cap: Option<usize>) -> Result<Self, KeyFault> {
        let mut rest = wire;
        let name = read_string(&mut rest).ok_or(KeyFault::Truncated)?;
        let key_type = std::str::from_utf8(name)
            .ok()
            .and_then(KeyType::from_name)
            .ok_or(KeyFault::UnknownType)?;
        if wire.len() > cap.unwrap_or_else(|| key_type.max_wire()) {
            return Err(KeyFault::TooLong);
        }
        Ok(Self {
            key_type,
            wire: wire.to_vec(),
            identity: key_wire::identity(key_type, wire)?,
            comment: None,
        })
    }

    /// The key that a certificate of `key_type` certifies, which the certificate holds as the fields of the wire form
    /// without the type string. It moves `rest` past them. The key is held to `cap` bytes of wire form, or to the length
    /// that a key line holds for its type if there is none, before the wire form is copied, so that a modulus of
    /// megabytes is never copied, and the copy is held to the same length.
    pub(crate) fn from_certified_fields(
        key_type: KeyType,
        rest: &mut &[u8],
        cap: Option<usize>,
    ) -> Result<Self, KeyFault> {
        let fields = key_wire::fields(key_type, rest)?;
        let name = key_type.name().as_bytes();
        let length = u32::try_from(name.len()).map_err(|_| KeyFault::TooLong)?;
        let length_prefix = length.to_be_bytes();
        let cap = cap.unwrap_or_else(|| key_type.max_wire());
        if length_prefix.len() + name.len() + fields.len() > cap {
            return Err(KeyFault::TooLong);
        }
        Self::from_wire_within(&[&length_prefix, name, fields].concat(), Some(cap))
    }

    #[must_use]
    pub const fn key_type(&self) -> KeyType {
        self.key_type
    }

    /// The key in its SSH wire form, which is what its base64 holds.
    #[must_use]
    pub fn wire(&self) -> &[u8] {
        &self.wire
    }

    /// Who holds the key's secret, so that a key and its FIDO twin compare equal.
    #[must_use]
    pub const fn identity(&self) -> &KeyIdentity {
        &self.identity
    }

    /// The comment after the key, which is never empty and has no space at either end.
    #[must_use]
    pub fn comment(&self) -> Option<&str> {
        self.comment.as_deref()
    }

    /// The fingerprint that `ssh-keygen -l` prints: `SHA256:` and the unpadded base64 of the SHA-256 of the wire form.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        fingerprint_of(&self.wire)
    }

    /// The key without its comment: its type and the base64 of its wire form, which is the part of a key line that an
    /// `allowed_signers` file needs and that holds no text of the document.
    #[must_use]
    pub fn key_text(&self) -> String {
        format!("{} {}", self.key_type.name(), base64::encode(&self.wire))
    }

    /// The key's 1 spelling as a key line: its type, the base64 of its wire form and its comment, if it has one. For a
    /// key that [`KeyLine::parse`] read, this is the text it read.
    #[must_use]
    pub fn line(&self) -> String {
        let mut line = self.key_text();
        if let Some(comment) = &self.comment {
            line.push(' ');
            line.push_str(comment);
        }
        line
    }
}

/// `SHA256:` and the unpadded base64 of the SHA-256 of `bytes`, which is how `ssh-keygen -l` writes a fingerprint. A seal
/// key, which is no key line, is shown the same way, so that the owner reads 1 spelling of a fingerprint.
pub(crate) fn fingerprint_of(bytes: &[u8]) -> String {
    format!(
        "SHA256:{}",
        base64::encode_unpadded(Sha256::digest(bytes).as_slice())
    )
}
