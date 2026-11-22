//! The to-be-signed bytes of an OpenSSH certificate (PROTOCOL.certkeys), read with nothing left over: they are the
//! certificate's marshalled form up to, and not including, the signature. `golang.org/x/crypto/ssh` writes them, and
//! this module is the independent reader that the helper decodes them with before it signs.
//!
//! A certificate that it reads is one that tilism could have built: user or host, with a window that ends after it
//! starts and before the year 9999, at least 1 principal, no space at either end of a key ID or a principal, no
//! reserved bytes, no extension data and only the critical options that tilism sets. What a certificate says is the
//! caller's to judge (who it names, for how long), because the decoder has no policy beyond the rules that
//! `certificate_rules` holds.
//!
//! The layout of those bytes is read once, by [`Layout`], and 2 readers build on it. [`Certificate::parse`] adds what
//! tilism requires of a certificate it signs. [`read_signed`] reads a whole certificate that someone else signed, as a
//! `host_cert` of a grants document holds it, and adds only that the layout is whole, which is all that bundle.md asks
//! of it.
//!
//! The 2 readers hold the keys differently. A key of [`Certificate::parse`] is held to the length of a key line, because
//! the request that holds it is bounded by nothing else. The certified key of [`read_signed`] is held to the rules of a
//! key line and to Go's bound on an RSA modulus, and its length is the input's, which the grants document's caps bound.
//! Both read the signature key as a key line, which is stricter than bundle.md and Go: the spec says that the reader does
//! not check the signature key, and Go only parses it. A host certificate that this reader refuses for a signer of a
//! type that a key line refuses (an RSA key of fewer than 2,048 bits, say) is one that Go accepts, and the host's own
//! check that the certificate verifies under an admin key refuses it as well, so no certificate that a host serves is
//! lost.

use crate::key_line::{KeyLine, KeyType};
use crate::refusal::{CertFault, CertField};
use crate::utc;
use crate::wire::{read_string, read_u32, read_u64};

/// Every certificate of tilism has the 32-byte nonce that `ssh.Certificate.SignCert` draws.
const NONCE_LEN: usize = 32;
/// The longest key ID, which is `names.MaxCertID`, because a KRL revokes a certificate by its ID.
const MAX_KEY_ID: usize = 128;
/// The longest principal. `account@host` is at most 32 + 1 + 64 bytes, and an address is shorter than that.
const MAX_PRINCIPAL: usize = 128;
/// The most principals, which is what OpenSSH reads (`SSHKEY_CERT_MAX_PRINCIPALS`).
const MAX_PRINCIPALS: usize = 256;
/// The longest field of critical options or of extensions. Tilism sets 2 options of at most 200 bytes each.
const MAX_OPTIONS: usize = 1024;

/// What a certificate is for (PROTOCOL.certkeys, "type").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CertType {
    User,
    Host,
}

impl CertType {
    /// The type that the wire's number names, which is 1 for a user and 2 for a host.
    fn from_wire(number: u32) -> Option<Self> {
        match number {
            1 => Some(Self::User),
            2 => Some(Self::Host),
            _ => None,
        }
    }
}

/// The critical options that tilism sets on a user certificate (certshape.go).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CriticalOption {
    ForceCommand,
    SourceAddress,
}

impl CriticalOption {
    const ALL: [Self; 2] = [Self::ForceCommand, Self::SourceAddress];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::ForceCommand => "force-command",
            Self::SourceAddress => "source-address",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|option| option.name() == name)
    }
}

/// A certificate that [`Certificate::parse`] read.
#[derive(Debug, Clone)]
pub(crate) struct Certificate {
    pub nonce: Vec<u8>,
    /// The key that the certificate certifies.
    pub key: KeyLine,
    pub serial: u64,
    pub cert_type: CertType,
    pub key_id: String,
    pub principals: Vec<String>,
    pub valid_after: u64,
    pub valid_before: u64,
    /// In the order of their names, which is the order that the bytes have.
    pub critical_options: Vec<(CriticalOption, String)>,
    /// The names, in order. An extension has no data here.
    pub extensions: Vec<String>,
    /// The key that signs it.
    pub signature_key: KeyLine,
}

impl Certificate {
    /// Reads `tbs`, which is the certificate up to its signature, and refuses it for the first fault of the layout in
    /// the order of the bytes, and then for the first rule that a certificate of tilism breaks. Each length is held to
    /// its bound before the field is copied or walked, and the bytes must end with the signature key.
    pub(crate) fn parse(tbs: &[u8]) -> Result<Self, CertFault> {
        let mut reader = Reader(tbs);
        let layout = Layout::read(&mut reader, None)?;
        let certificate = Self::of(layout)?;
        if !reader.0.is_empty() {
            return Err(CertFault::TrailingBytes);
        }
        Ok(certificate)
    }

    /// The certificate that `layout` holds, if it is 1 that tilism could have built.
    fn of(layout: Layout<'_>) -> Result<Self, CertFault> {
        if layout.nonce.len() != NONCE_LEN {
            return Err(CertFault::NonceLength);
        }
        let cert_type = layout.cert_type().ok_or(CertFault::NotUserOrHost)?;
        let key_id = name(
            bound(layout.key_id, MAX_KEY_ID, CertField::KeyId)?,
            CertField::KeyId,
        )?;
        let principals = principals(layout.principals)?;
        if layout.valid_after >= layout.valid_before {
            return Err(CertFault::Window);
        }
        if layout.valid_before > utc::MAX_SECONDS {
            return Err(CertFault::TimeRange);
        }
        let critical_options = critical_options(bound(
            layout.critical_options,
            MAX_OPTIONS,
            CertField::CriticalOptions,
        )?)?;
        let extensions = extensions(bound(
            layout.extensions,
            MAX_OPTIONS,
            CertField::Extensions,
        )?)?;
        if !layout.reserved.is_empty() {
            return Err(CertFault::Reserved);
        }
        Ok(Self {
            nonce: layout.nonce.to_vec(),
            key: layout.key,
            serial: layout.serial,
            cert_type,
            key_id,
            principals,
            valid_after: layout.valid_after,
            valid_before: layout.valid_before,
            critical_options,
            extensions,
            signature_key: layout.signature_key,
        })
    }

    /// How many seconds the certificate is valid for, which is more than 0.
    pub(crate) fn lifetime(&self) -> u64 {
        self.valid_before.saturating_sub(self.valid_after)
    }
}

/// A certificate as PROTOCOL.certkeys lays it out, from its type to the key that signed it. A field of variable length
/// is the bytes that the wire holds, borrowed from the input, and the 2 keys are parsed as a key line is. It holds the
/// certificate to its layout and to nothing else: every rule on top of that is [`Certificate::parse`]'s or
/// [`read_signed`]'s.
pub(crate) struct Layout<'a> {
    /// The type of the certified key, from the certificate's own type name.
    pub(crate) key_type: KeyType,
    nonce: &'a [u8],
    /// The key that the certificate certifies.
    pub(crate) key: KeyLine,
    serial: u64,
    cert_type: u32,
    pub(crate) key_id: &'a [u8],
    principals: &'a [u8],
    valid_after: u64,
    valid_before: u64,
    critical_options: &'a [u8],
    extensions: &'a [u8],
    reserved: &'a [u8],
    signature_key: KeyLine,
}

impl<'a> Layout<'a> {
    /// Reads the fields up to and including the signature key, in the order of the bytes, and moves `reader` past them.
    /// The certified key is held to `certified_cap` bytes of wire form, or to the length that a key line holds for its
    /// type if there is none, before it is copied, and the signature key is held to the length of its type, so that a
    /// key of megabytes is never copied.
    fn read(reader: &mut Reader<'a>, certified_cap: Option<usize>) -> Result<Self, CertFault> {
        let key_type =
            KeyType::from_certificate_name(reader.string()?).ok_or(CertFault::UnknownKeyType)?;
        let nonce = reader.string()?;
        let key = KeyLine::from_certified_fields(key_type, &mut reader.0, certified_cap)
            .map_err(CertFault::CertifiedKey)?;
        let serial = reader.u64()?;
        let cert_type = reader.u32()?;
        let key_id = reader.string()?;
        let principals = reader.string()?;
        let (valid_after, valid_before) = (reader.u64()?, reader.u64()?);
        let critical_options = reader.string()?;
        let extensions = reader.string()?;
        let reserved = reader.string()?;
        let signature_key =
            KeyLine::from_wire(reader.string()?).map_err(CertFault::SignatureKey)?;
        Ok(Self {
            key_type,
            nonce,
            key,
            serial,
            cert_type,
            key_id,
            principals,
            valid_after,
            valid_before,
            critical_options,
            extensions,
            reserved,
            signature_key,
        })
    }

    /// What the certificate is for, or `None` for a number that is neither user nor host.
    pub(crate) fn cert_type(&self) -> Option<CertType> {
        CertType::from_wire(self.cert_type)
    }
}

/// Reads `wire`, the whole certificate with its signature as an `authorized_keys` line holds it, and holds it to its
/// layout alone. The principals are a run of whole strings, whatever their text, number and length. The critical
/// options and the extensions are in strictly increasing order with data that is empty or 1 string that is not empty,
/// and the signature is a format and a blob, with nothing after them unless the format is a FIDO one. That is what
/// `golang.org/x/crypto/ssh` reads and writes back as it read it, and bundle.md's host check compares the line with the
/// written-back certificate, so a certificate that Go refuses is refused here, and one that Go accepts is accepted
/// unless its signature key is not a key line (see the module comment). The test `a_document_that_breaks_a_rule_is_refused_with_the_reason_of_the_rule` in
/// `tests/grants.rs` holds that claim for each of its kinds of certificate. Whether the signature verifies, when the
/// certificate is valid, who it names and who signed it are not asked.
///
/// The certified key is held to the rules of a key line and to nothing shorter than the input, which the caller bounds.
pub(crate) fn read_signed(wire: &[u8]) -> Result<Signed<'_>, CertFault> {
    let mut reader = Reader(wire);
    let layout = Layout::read(&mut reader, Some(wire.len()))?;
    let to_sign = wire
        .get(..wire.len().saturating_sub(reader.0.len()))
        .unwrap_or_default();
    whole_strings(layout.principals)?;
    for (field, names) in [
        (layout.critical_options, CertField::CriticalOptions),
        (layout.extensions, CertField::Extensions),
    ] {
        for (_, data) in pairs(field, names)? {
            round_trip_value(data)?;
        }
    }
    let signature_field = reader.string()?;
    signature(signature_field)?;
    if !reader.0.is_empty() {
        return Err(CertFault::TrailingBytes);
    }
    Ok(Signed {
        layout,
        to_sign,
        signature_field,
    })
}

/// A whole certificate that [`read_signed`] read: its layout, and the 2 parts that make its signature checkable.
pub(crate) struct Signed<'a> {
    pub(crate) layout: Layout<'a>,
    /// The bytes to sign (signer.md, "Notation"): the wire form up to and including the signature key, which is every
    /// byte before the signature.
    pub(crate) to_sign: &'a [u8],
    /// The content of the signature, which is its format and its signature bytes, each a string.
    pub(crate) signature_field: &'a [u8],
}

/// Refuses `field` unless it is strings to its end. It keeps none of them, because the principals of a certificate that
/// someone else signed are not read.
fn whole_strings(field: &[u8]) -> Result<(), CertFault> {
    let mut reader = Reader(field);
    while !reader.0.is_empty() {
        reader.string()?;
    }
    Ok(())
}

/// The data of an option or an extension, which Go keeps only as far as it writes back: empty data, or 1 string that is
/// not empty. Go writes an empty value as empty data, so data that holds an empty string is not what it read.
fn round_trip_value(data: &[u8]) -> Result<(), CertFault> {
    if option_value(data)?.is_empty() && !data.is_empty() {
        return Err(CertFault::EmptyValue);
    }
    Ok(())
}

/// The signature field of a certificate: the signature's format and its blob, as strings, and after them whatever a
/// FIDO signature adds.
fn signature(field: &[u8]) -> Result<(), CertFault> {
    let mut reader = Reader(field);
    let format = reader.string()?;
    reader.string()?;
    let is_fido = KeyType::from_certificate_name(format)
        .or_else(|| {
            std::str::from_utf8(format)
                .ok()
                .and_then(KeyType::from_name)
        })
        .is_some_and(KeyType::is_fido);
    if is_fido || reader.0.is_empty() {
        Ok(())
    } else {
        Err(CertFault::TrailingBytes)
    }
}

/// The front of the bytes that are left to read.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn string(&mut self) -> Result<&'a [u8], CertFault> {
        read_string(&mut self.0).ok_or(CertFault::Truncated)
    }

    /// A string of at most `limit` bytes of the text `field`.
    fn bounded(&mut self, limit: usize, field: CertField) -> Result<&'a [u8], CertFault> {
        bound(self.string()?, limit, field)
    }

    fn u32(&mut self) -> Result<u32, CertFault> {
        read_u32(&mut self.0).ok_or(CertFault::Truncated)
    }

    fn u64(&mut self) -> Result<u64, CertFault> {
        read_u64(&mut self.0).ok_or(CertFault::Truncated)
    }
}

/// `bytes`, if there are at most `limit` of them in the text `field`.
fn bound(bytes: &[u8], limit: usize, field: CertField) -> Result<&[u8], CertFault> {
    if bytes.len() > limit {
        return Err(CertFault::TooLong(field));
    }
    Ok(bytes)
}

/// `bytes` as text that the owner is shown, which is not empty and is UTF-8.
fn text(bytes: &[u8], field: CertField) -> Result<String, CertFault> {
    if bytes.is_empty() {
        return Err(CertFault::Empty(field));
    }
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| CertFault::NotUtf8(field))
}

/// `bytes` as a key ID or a principal, which is text that the owner is shown and also has no space at either end,
/// because `escape` does not quote it and a space there would be invisible.
fn name(bytes: &[u8], field: CertField) -> Result<String, CertFault> {
    let name = text(bytes, field)?;
    if name.starts_with(' ') || name.ends_with(' ') {
        return Err(CertFault::EdgeSpace(field));
    }
    Ok(name)
}

/// The principals, each a string inside the field, to the end of it.
fn principals(field: &[u8]) -> Result<Vec<String>, CertFault> {
    let mut reader = Reader(field);
    let mut principals = Vec::new();
    while !reader.0.is_empty() {
        if principals.len() == MAX_PRINCIPALS {
            return Err(CertFault::TooManyPrincipals);
        }
        let principal = reader.bounded(MAX_PRINCIPAL, CertField::Principal)?;
        principals.push(name(principal, CertField::Principal)?);
    }
    if principals.is_empty() {
        return Err(CertFault::NoPrincipals);
    }
    Ok(principals)
}

/// The name and the data of each pair of a critical options field or an extensions field.
type Pairs<'a> = Vec<(&'a [u8], &'a [u8])>;

/// The pairs of a critical options field or an extensions field: a name and the data, as strings to the end of the
/// field. The names are in strictly increasing order, as PROTOCOL.certkeys requires, which also keeps a name from
/// appearing twice with 2 meanings.
fn pairs(field: &[u8], names: CertField) -> Result<Pairs<'_>, CertFault> {
    let mut reader = Reader(field);
    let mut previous: Option<&[u8]> = None;
    let mut pairs = Vec::new();
    while !reader.0.is_empty() {
        let name = reader.string()?;
        if previous.is_some_and(|before| before >= name) {
            return Err(CertFault::NotInOrder(names));
        }
        previous = Some(name);
        pairs.push((name, reader.string()?));
    }
    Ok(pairs)
}

fn critical_options(field: &[u8]) -> Result<Vec<(CriticalOption, String)>, CertFault> {
    pairs(field, CertField::CriticalOptions)?
        .into_iter()
        .map(|(name, data)| {
            let name = text(name, CertField::CriticalOptions)?;
            let option =
                CriticalOption::from_name(&name).ok_or(CertFault::UnknownCriticalOption)?;
            Ok((
                option,
                text(option_value(data)?, CertField::CriticalOptions)?,
            ))
        })
        .collect()
}

/// The value of a critical option, which its data holds as 1 string (empty data holds an empty value).
fn option_value(data: &[u8]) -> Result<&[u8], CertFault> {
    let mut rest = data;
    let value = if data.is_empty() {
        data
    } else {
        read_string(&mut rest).ok_or(CertFault::Truncated)?
    };
    if rest.is_empty() {
        Ok(value)
    } else {
        Err(CertFault::TrailingBytes)
    }
}

fn extensions(field: &[u8]) -> Result<Vec<String>, CertFault> {
    pairs(field, CertField::Extensions)?
        .into_iter()
        .map(|(name, data)| {
            let name = text(name, CertField::Extensions)?;
            if data.is_empty() {
                Ok(name)
            } else {
                Err(CertFault::ExtensionData)
            }
        })
        .collect()
}
