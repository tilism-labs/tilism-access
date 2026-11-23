//! The certificates of `sign-host-certs` (signer.md, "`sign-host-certs`", step 5, and "The host certificate"): each is a
//! host certificate of the profile that this call's key can check, no 2 share a key ID, and there are no more than the
//! approval shows. The digest that the helper answers with is here too, because it is made of these certificates and
//! nothing else.

use std::collections::BTreeSet;

use sha2::{Digest, Sha256};

use super::fault::HostCertsFault;
use crate::canonical::Limits;
use crate::certificate::Certificate;
use crate::certificate_rules::check_host_profile;
use crate::refusal::Refusal;
use crate::request::Context;
use crate::sshsig;
use crate::text::{Quoted, Text};

/// The most certificates that 1 request carries: 1 for each server of the largest policy. The approval names every
/// certificate with every name it carries, so a request of more certificates than a policy has servers is a request that
/// the owner could not read, and the count bounds what the describer builds.
pub(super) const CERTIFICATE_LIMIT: usize = Limits::GRANTS.max_entries;

/// The certificates of a request that passed.
pub(super) struct Checked {
    /// In the order of the chunks.
    pub(super) certificates: Vec<Certificate>,
    /// The SHA-256 of the bytes to sign of each, in the order of the chunks, which is what the certificate record holds.
    pub(super) hashes: Vec<[u8; 32]>,
}

/// Checks `chunks`, the bytes to sign of each certificate, with the key and the clock of `context`.
///
/// # Errors
///
/// [`HostCertsFault::TooManyCertificates`] and [`HostCertsFault::DuplicateKeyId`], [`Refusal::PlainSshsig`] for a chunk
/// that starts as an SSHSIG preimage does, and [`Refusal::Certificate`] for bytes that are no certificate that the
/// decoder reads and for a certificate that breaks the host certificate profile.
pub(super) fn check(context: &Context, chunks: &[&[u8]]) -> Result<Checked, Refusal> {
    if chunks.len() > CERTIFICATE_LIMIT {
        return Err(Refusal::HostCerts(HostCertsFault::TooManyCertificates {
            count: chunks.len(),
            limit: CERTIFICATE_LIMIT,
        }));
    }
    let mut key_ids = BTreeSet::new();
    let mut checked = Checked {
        certificates: Vec::with_capacity(chunks.len()),
        hashes: Vec::with_capacity(chunks.len()),
    };
    for chunk in chunks {
        sshsig::refuse_preimage(chunk)?;
        let certificate = Certificate::parse(chunk).map_err(Refusal::Certificate)?;
        check_host_profile(&certificate, &context.key, context.now)
            .map_err(Refusal::Certificate)?;
        if !key_ids.insert(certificate.key_id.clone()) {
            return Err(Refusal::HostCerts(HostCertsFault::DuplicateKeyId {
                key_id: Quoted::new(&certificate.key_id),
            }));
        }
        checked.hashes.push(Sha256::digest(chunk).into());
        checked.certificates.push(certificate);
    }
    Ok(checked)
}

/// The digest line of the answer: `digest ` and the SHA-256 of the concatenation of each certificate's raw SHA-256
/// (`hashes`), sorted bytewise, so that it binds the set of certificates and not their order.
pub(super) fn digest_line(hashes: &[[u8; 32]]) -> String {
    let mut sorted = hashes.to_vec();
    sorted.sort_unstable();
    let mut hash = Sha256::new();
    for one in &sorted {
        hash.update(one);
    }
    let digest = hash.finalize();
    format!("digest {}", Text::hex(&digest).as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The 2 placeholder certificates of the worked example in signer.md, whose second hash sorts first.
    #[test]
    fn the_digest_line_of_the_spec_example_binds_the_set_and_not_the_order() {
        let hash = |bytes: &[u8]| -> [u8; 32] { Sha256::digest(bytes).into() };
        let one = hash(b"host certificate one");
        let two = hash(b"host certificate two");
        assert_eq!(
            Text::hex(&one).as_str(),
            "d579818e849bbcc12e688809dcdb40aea912dbf2df27a3576dd97b4c6664b415"
        );
        assert_eq!(
            Text::hex(&two).as_str(),
            "32d9c6cf14d756aa2f8181898a892be61cf407edc66dae0475f3b1f723599e4b"
        );
        let line = "digest 211bc5ffeb01decbc923c08a574b351e057539d94d28953500155f16ac42784c";
        assert_eq!(digest_line(&[one, two]), line);
        assert_eq!(digest_line(&[two, one]), line);
    }
}
