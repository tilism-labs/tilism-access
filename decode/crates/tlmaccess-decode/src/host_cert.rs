//! The host certificate of a grants document (bundle.md, "Host certificates"): exactly 1 OpenSSH host certificate,
//! written as `authorized_keys` writes it.
//!
//! The line has the spelling of a key line, with the name of a host certificate type for the key type, and the
//! certificate is read by the same code that reads the certificates the helper signs, so a layout has 1 reader. The
//! certified key is held to the types and the RSA rules of a key line. The reader keeps the bytes to sign and the
//! signature field, and reads nothing of the window, the names or the signer, because the host checks those before it
//! serves the certificate. Only `sign-publish` uses the signature, to hold a certificate to the key of its call.

use std::fmt;

use sha2::{Digest, Sha256};

use crate::certificate::{self, CertType};
use crate::key_line::{KeyFault, LineParts};
use crate::refusal::CertFault;
use crate::{KeyLine, base64};

/// A host certificate that the grants reader accepted, as far as the reader reads one.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct HostCert {
    /// The host key that the certificate certifies.
    pub key: KeyLine,
    /// The key ID of the certificate, which the host certificate table makes the name of its server. Bytes, because the
    /// reader asks nothing of its text.
    pub(crate) key_id: Vec<u8>,
    /// The bytes to sign of the certificate, which `sign-host-certs` signed and the certificate record names by hash
    /// (signer.md, "`sign-host-certs`").
    pub(crate) to_sign: Vec<u8>,
    /// The signature of the certificate, as its last field holds it.
    pub(crate) signature_field: Vec<u8>,
}

/// Why a text is not exactly 1 host certificate. No variant holds text of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostCertFault {
    /// The line is not spelled as a key line is, or its type name is not the certificate's own.
    Line(KeyFault),
    /// The certificate's bytes are not laid out as PROTOCOL.certkeys has them.
    Layout(CertFault),
    /// The certificate is a user certificate, or of a type that is neither.
    NotHost,
}

impl fmt::Display for HostCertFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Line(fault) => {
                write!(f, "the line is not spelled as a certificate line: {fault}")
            }
            Self::Layout(fault) => write!(
                f,
                "the certificate is not laid out as OpenSSH has it: {fault}"
            ),
            Self::NotHost => f.write_str("the certificate is not a host certificate"),
        }
    }
}

impl HostCert {
    /// The SHA-256 of the bytes to sign, which is how the certificate record names a certificate, recomputed from the
    /// certificate itself.
    pub(crate) fn record_hash(&self) -> [u8; 32] {
        Sha256::digest(&self.to_sign).into()
    }

    /// Reads `line` as exactly 1 host certificate: printable ASCII with no quote and no comma, a type name, 1 space,
    /// the canonical base64 of the certificate and optionally 1 space and a comment, as [`KeyLine::parse`] spells a key
    /// line. The line has no length bound of its own, because a certificate is longer than a key line holds, so the
    /// caller bounds it. A certified key that a key line may not hold, such as an RSA key of fewer than 2,048 bits, is
    /// refused, and a key that a key line is too short for, such as an RSA key of 8,192 bits, is not.
    pub(crate) fn parse(line: &str) -> Result<Self, HostCertFault> {
        let parts = LineParts::split(line).map_err(HostCertFault::Line)?;
        let wire =
            base64::decode_canonical(parts.encoded).ok_or(HostCertFault::Line(KeyFault::Base64))?;
        let signed = certificate::read_signed(&wire).map_err(HostCertFault::Layout)?;
        let layout = signed.layout;
        if layout.key_type.certificate_name() != parts.type_name {
            return Err(HostCertFault::Line(KeyFault::TypeMismatch));
        }
        if layout.cert_type() != Some(CertType::Host) {
            return Err(HostCertFault::NotHost);
        }
        Ok(Self {
            key_id: layout.key_id.to_vec(),
            key: layout.key,
            to_sign: signed.to_sign.to_vec(),
            signature_field: signed.signature_field.to_vec(),
        })
    }
}
