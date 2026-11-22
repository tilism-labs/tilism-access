//! What ties the certificates of a `sign-host-certs` request to its bundles and its policy (signer.md, "`sign-host-certs`"
//! steps 4 and 5, and "The host certificate"): the bundles carry no certificate, and each certificate is for a server that
//! a bundle is for, with the principals that the policy gives that server. The profile of a certificate alone is
//! `certificates`, and the checks of a bundle alone are `sign_publish::bundles`.

use std::collections::BTreeSet;

use super::certificates::Checked;
use super::fault::HostCertsFault;
use crate::certificate::Certificate;
use crate::grants::Described;
use crate::policy::{Doc as PolicyDoc, Host};
use crate::text::Quoted;

/// Checks `bundles`, which `sign_publish::bundles::decode_all` has decoded against `policy`, and `certificates` against
/// each other and against `policy`.
///
/// # Errors
///
/// [`HostCertsFault::BundleHoldsCertificate`], [`HostCertsFault::KeepWithCertificate`],
/// [`HostCertsFault::CertificateServer`] and [`HostCertsFault::CertificatePrincipals`].
pub(super) fn check(
    policy: &PolicyDoc,
    bundles: &[Described],
    certificates: &Checked,
) -> Result<(), HostCertsFault> {
    let certified: BTreeSet<&str> = certificates
        .certificates
        .iter()
        .map(|certificate| certificate.key_id.as_str())
        .collect();
    for bundle in bundles {
        let doc = bundle.grants.doc();
        let server = || Quoted::new(&doc.server);
        if doc.host_cert.is_some() {
            return Err(HostCertsFault::BundleHoldsCertificate { server: server() });
        }
        if doc.host_cert_keep && certified.contains(doc.server.as_str()) {
            return Err(HostCertsFault::KeepWithCertificate { server: server() });
        }
    }
    let servers: BTreeSet<&str> = bundles
        .iter()
        .map(|bundle| bundle.grants.doc().server.as_str())
        .collect();
    for certificate in &certificates.certificates {
        let key_id = || Quoted::new(&certificate.key_id);
        let host = policy
            .hosts
            .get(&certificate.key_id)
            .filter(|_| servers.contains(certificate.key_id.as_str()))
            .ok_or_else(|| HostCertsFault::CertificateServer { key_id: key_id() })?;
        if !has_servers_principals(certificate, host) {
            return Err(HostCertsFault::CertificatePrincipals { key_id: key_id() });
        }
    }
    Ok(())
}

/// Whether the principals of `certificate` are its key ID, which is the server's name, then the server's `names`, then its
/// `addrs`, in the policy's order with any repeated value repeated.
fn has_servers_principals(certificate: &Certificate, host: &Host) -> bool {
    let wanted = std::iter::once(&certificate.key_id)
        .chain(&host.names)
        .chain(&host.addrs);
    certificate.principals.iter().eq(wanted)
}
