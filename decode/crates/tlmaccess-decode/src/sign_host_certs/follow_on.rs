//! The follow-on of a `sign-host-certs` (signer.md, "`sign-host-certs`", step 8): the `sign-publish` that `tilism`
//! sends once it holds the certificates, whose bytes to sign the helper signs under the approval of `sign-host-certs`
//! and keeps for that call. It is built from the request and the helper's own signatures, so a request whose chunks
//! are the follow-on's is the publish that the owner approved, with only the `host_cert` that the helper signed added,
//! in its 1 spelling.
//!
//! `tilism` writes the same bytes: it reads each signature line of the helper's answer into a certificate
//! (`internal/signer`'s `parseSignature`), writes the certificate as `authorized_keys` does with no comment
//! (`internal/client/publish`'s `reissueCerts`), and encodes each bundle again with that `host_cert` added.

use std::fmt;

use super::frame;
use crate::grants::{self, Grants};
use crate::{base64, canonical, certificate, sshsig, wire};

/// The format of a certificate's signature by the helper, whose key is a P-256 key and whose answer is an ECDSA
/// signature, which `tilism` writes as this format.
const SIGNATURE_FORMAT: &[u8] = b"ecdsa-sha2-nistp256";
/// The ASN.1 tags of the ECDSA-Sig-Value that the helper answers (RFC 5480 section 2.2.3).
const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;

/// Why the follow-on of a request cannot be built. The helper then refuses the whole `sign-host-certs`: it answers no
/// certificate and keeps nothing of the call, neither the record nor a signature, so a follow-on finds nothing kept and
/// is refused. No variant holds bytes of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FollowOnFault {
    /// The request is no `sign-host-certs` request that frames.
    Framing,
    /// The request is not the one whose approved record the caller gave, so the owner did not approve it.
    Unapproved,
    /// There are not as many signatures as the request has certificates.
    Count {
        certificates: usize,
        signatures: usize,
    },
    /// Signature `index` is not the DER of an ECDSA-Sig-Value whose 2 integers are positive.
    Signature { index: usize },
    /// Certificate `index`, with its signature, is no certificate as OpenSSH lays one out.
    Certificate { index: usize },
    /// Certificate `index` is for no server that a bundle of the request is for, or for one that an earlier certificate
    /// is for.
    Server { index: usize },
    /// Bundle `index` is no grants document, already holds a `host_cert`, or is no grants document once its `host_cert`
    /// is added.
    Bundle { index: usize },
}

impl fmt::Display for FollowOnFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Framing => f.write_str("the request is no sign-host-certs request that frames"),
            Self::Unapproved => f.write_str("the request is not the one that the owner approved"),
            Self::Count {
                certificates,
                signatures,
            } => write!(
                f,
                "the request has {certificates} certificates and there are {signatures} signatures"
            ),
            Self::Signature { index } => {
                write!(f, "signature {index} is not an ECDSA-Sig-Value in DER")
            }
            Self::Certificate { index } => {
                write!(
                    f,
                    "certificate {index} with its signature is not laid out as OpenSSH has it"
                )
            }
            Self::Server { index } => write!(
                f,
                "certificate {index} is for no server of a bundle, or for one that an earlier certificate is for"
            ),
            Self::Bundle { index } => write!(
                f,
                "bundle {index} is no grants document that a host_cert can be added to"
            ),
        }
    }
}

/// The follow-on of a `sign-host-certs` request as the helper keeps it: the bytes that it signs for the follow-on, and
/// the digest that the follow-on's request must give. It holds no chunk, because a bundle's message can be as large as
/// a grants document and the helper keeps this in its own bounded state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FollowOn {
    preimages: Vec<Vec<u8>>,
    digest: [u8; 32],
}

impl FollowOn {
    /// The bytes to sign of each pair of the follow-on, in the order of its chunks, which is the order of
    /// `sign-publish`'s signatures: the preimages of the policy and the key list as they came, the preimage of each
    /// bundle in its place, and the preimages of the host-key pairs as they came.
    #[must_use]
    pub fn preimages(&self) -> &[Vec<u8>] {
        &self.preimages
    }

    /// The SHA-256 of the follow-on's 4 + 2n + 2k chunks, each with its 4-byte length in front, as the approved record
    /// frames its chunks. A `sign-publish` request is its chunks framed back to back, so this is the SHA-256 of the
    /// follow-on's stdin, and a request whose stdin gives it has the follow-on's chunks, byte for byte, in their places
    /// (signer.md, "The checks", step 3).
    #[must_use]
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
}

/// The follow-on of `stdin`, a `sign-host-certs` request that decoded, once its certificates are signed with
/// `signatures`, the DER signatures that the helper answers, in the order of the certificates. A bundle whose server
/// has a certificate is the request's bundle with the `host_cert` of that certificate added, which is its type, 1 space
/// and the base64 of the certificate, and any other is the request's bundle.
///
/// `approved` is the approved record that `decode` gave for the request, its `publish_digest`, and the request must
/// give that record, so that what is signed is built from the request that the owner approved and no other bytes. That
/// is the one check of `decode` that it makes again, and it reads each built bundle again as a grants document.
///
/// # Errors
///
/// [`FollowOnFault::Framing`] or [`FollowOnFault::Unapproved`] for a request that is not the approved one, and
/// otherwise a [`FollowOnFault`] for the first certificate or bundle that the follow-on cannot be built with.
pub fn follow_on(
    stdin: &[u8],
    approved: &[u8],
    signatures: &[impl AsRef<[u8]>],
) -> Result<FollowOn, FollowOnFault> {
    let request = frame::read(stdin).map_err(|_| FollowOnFault::Framing)?;
    if request.publish.approved_digest(&request.bundles)[..] != *approved {
        return Err(FollowOnFault::Unapproved);
    }
    if signatures.len() != request.certificates.len() {
        return Err(FollowOnFault::Count {
            certificates: request.certificates.len(),
            signatures: signatures.len(),
        });
    }
    let mut lines = request
        .certificates
        .iter()
        .zip(signatures)
        .enumerate()
        .map(|(index, (to_sign, der))| CertificateLine::of(index, to_sign, der.as_ref()).map(Some))
        .collect::<Result<Vec<_>, _>>()?;
    let bundles = request
        .bundles
        .iter()
        .enumerate()
        .map(|(index, bundle)| certified(index, bundle, &mut lines))
        .collect::<Result<Vec<_>, _>>()?;
    if let Some(index) = lines.iter().position(Option::is_some) {
        return Err(FollowOnFault::Server { index });
    }
    let pairs: Vec<_> = bundles
        .into_iter()
        .map(|bundle| (sshsig::preimage(grants::NAMESPACE, &bundle), bundle))
        .collect();
    let publish = &request.publish;
    let digest = publish.digest_with(
        pairs
            .iter()
            .flat_map(|(preimage, message)| [preimage.as_slice(), message.as_slice()]),
    );
    let preimages = [publish.policy.preimage, publish.key_list.preimage]
        .into_iter()
        .map(<[u8]>::to_vec)
        .chain(pairs.into_iter().map(|(preimage, _)| preimage))
        .chain(publish.host_keys.iter().map(|pair| pair.preimage.to_vec()))
        .collect();
    Ok(FollowOn { preimages, digest })
}

/// Bundle `index` of the request as the follow-on carries it, with the `host_cert` of the first line of `lines` for its
/// server, which it takes, so that no line goes to 2 bundles. A bundle with a `host_cert` added is read again as a
/// grants document, because the member can break a rule or a cap that the request's bundle kept, and the helper signs
/// only a bundle that a server would take.
fn certified(
    index: usize,
    bundle: &[u8],
    lines: &mut [Option<CertificateLine>],
) -> Result<Vec<u8>, FollowOnFault> {
    let fault = FollowOnFault::Bundle { index };
    let document = Grants::parse(grants::NAMESPACE, bundle).map_err(|_| fault)?;
    let server = document.doc().server.as_bytes();
    let line = lines
        .iter_mut()
        .find(|line| line.as_ref().is_some_and(|line| line.key_id == server))
        .and_then(Option::take);
    let Some(line) = line else {
        return Ok(bundle.to_vec());
    };
    let mut value = String::new();
    canonical::push_string(&mut value, &line.text);
    let built = canonical::with_member(bundle, grants::HOST_CERT, value.as_bytes()).ok_or(fault)?;
    Grants::parse(grants::NAMESPACE, &built).map_err(|_| fault)?;
    Ok(built)
}

/// A signed certificate as a `host_cert` holds it, and the key ID that names its server.
struct CertificateLine {
    key_id: Vec<u8>,
    text: String,
}

impl CertificateLine {
    /// Certificate `index`, `to_sign` with the signature `der` appended as its last field, written as its type, 1 space
    /// and the base64 of its bytes.
    fn of(index: usize, to_sign: &[u8], der: &[u8]) -> Result<Self, FollowOnFault> {
        let blob = signature_blob(der).ok_or(FollowOnFault::Signature { index })?;
        let mut field = Vec::new();
        wire::push_string(&mut field, SIGNATURE_FORMAT);
        wire::push_string(&mut field, &blob);
        let mut bytes = to_sign.to_vec();
        wire::push_string(&mut bytes, &field);
        let layout = certificate::read_signed(&bytes)
            .map_err(|_| FollowOnFault::Certificate { index })?
            .layout;
        Ok(Self {
            key_id: layout.key_id.to_vec(),
            text: format!(
                "{} {}",
                layout.key_type.certificate_name(),
                base64::encode(&bytes)
            ),
        })
    }
}

/// The blob of an SSH ECDSA signature, the mpints r and s (RFC 5656 section 3.1.2), of `der`, an ASN.1 DER
/// ECDSA-Sig-Value. A positive DER INTEGER is the minimal two's complement of its value, which is how an mpint spells
/// it, so the content of each is copied. It refuses a length in the long form, which DER allows only for 128 bytes or
/// more and no part of a P-256 signature needs, an integer that is not minimal, zero or negative, which no ECDSA
/// signature has, and any byte after the sequence or inside it after the 2 integers.
fn signature_blob(der: &[u8]) -> Option<Vec<u8>> {
    let mut rest = der;
    let mut integers = element(&mut rest, SEQUENCE)?;
    if !rest.is_empty() {
        return None;
    }
    let mut blob = Vec::new();
    for _ in 0..2 {
        wire::push_string(&mut blob, positive(element(&mut integers, INTEGER)?)?);
    }
    integers.is_empty().then_some(blob)
}

/// The content of the DER element of `tag` at the front of `rest`, whose length is in the short form, and moves `rest`
/// past it.
fn element<'a>(rest: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let (&[found, length], tail) = rest.split_first_chunk::<2>()?;
    if found != tag || length >= 0x80 {
        return None;
    }
    let (content, tail) = tail.split_at_checked(usize::from(length))?;
    *rest = tail;
    Some(content)
}

/// `content`, when it is the minimal DER of an integer above 0.
fn positive(content: &[u8]) -> Option<&[u8]> {
    match content {
        [] | [0] => None,
        [first, ..] if first & 0x80 != 0 => None,
        [0, second, ..] if second & 0x80 == 0 => None,
        _ => Some(content),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_der_signature_becomes_the_mpints_of_its_2_integers() {
        let der = [SEQUENCE, 7, INTEGER, 1, 0x01, INTEGER, 2, 0x00, 0x80];
        let want = [0, 0, 0, 1, 0x01, 0, 0, 0, 2, 0x00, 0x80];
        assert_eq!(signature_blob(&der).as_deref(), Some(&want[..]));
    }

    #[test]
    fn bytes_that_are_no_der_of_2_positive_integers_are_refused() {
        let rows: [(&str, &[u8]); 10] = [
            ("empty", &[]),
            ("another tag", &[0x31, 6, INTEGER, 1, 1, INTEGER, 1, 1]),
            (
                "a long-form length",
                &[SEQUENCE, 0x81, 6, INTEGER, 1, 1, INTEGER, 1, 1],
            ),
            (
                "a byte after the sequence",
                &[SEQUENCE, 6, INTEGER, 1, 1, INTEGER, 1, 1, 0],
            ),
            (
                "a third integer",
                &[SEQUENCE, 9, INTEGER, 1, 1, INTEGER, 1, 1, INTEGER, 1, 1],
            ),
            ("1 integer", &[SEQUENCE, 3, INTEGER, 1, 1]),
            (
                "an empty integer",
                &[SEQUENCE, 5, INTEGER, 0, INTEGER, 1, 1],
            ),
            ("a zero", &[SEQUENCE, 6, INTEGER, 1, 0, INTEGER, 1, 1]),
            (
                "a negative integer",
                &[SEQUENCE, 6, INTEGER, 1, 0x80, INTEGER, 1, 1],
            ),
            (
                "a leading zero that is not needed",
                &[SEQUENCE, 7, INTEGER, 2, 0, 1, INTEGER, 1, 1],
            ),
        ];
        for (name, der) in rows {
            assert_eq!(signature_blob(der), None, "{name}");
        }
    }
}
