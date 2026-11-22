//! The rules of `sign-host-certs` that no 1 document breaks (signer.md, "`sign-host-certs`", steps 3 and 5). The rules of a
//! document are the refusals of that document's reader.

use std::fmt;

use crate::text::Quoted;

/// What a `sign-host-certs` request breaks that is a rule of the request and no fault of a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostCertsFault {
    /// The request's expiry is not after the helper's clock.
    Expired,
    /// The request is good for more than 2 minutes by the helper's clock.
    TooFar,
    /// The request carries more certificates than the approval shows.
    TooManyCertificates { count: usize, limit: usize },
    /// Two certificates have the same key ID, which is how the helper tells servers apart.
    DuplicateKeyId { key_id: Quoted },
    /// A bundle of the request holds a `host_cert`, which the follow-on adds and the request never carries.
    BundleHoldsCertificate { server: Quoted },
    /// The bundle of a server that gets a certificate in the request holds `host_cert_keep`.
    KeepWithCertificate { server: Quoted },
    /// A certificate's key ID is the server of no bundle of the request, or of no server of the policy.
    CertificateServer { key_id: Quoted },
    /// A certificate's principals are not its server's name, `names` and `addrs` in the policy's order.
    CertificatePrincipals { key_id: Quoted },
}

impl fmt::Display for HostCertsFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Expired => f.write_str("the request has expired by this helper's clock"),
            Self::TooFar => {
                f.write_str("the request is good for more than 2 minutes by this helper's clock")
            }
            Self::TooManyCertificates { count, limit } => write!(
                f,
                "the request carries {count} certificates, and the approval shows at most {limit}"
            ),
            Self::DuplicateKeyId { key_id } => {
                write!(f, "2 certificates have the key ID {key_id}")
            }
            Self::BundleHoldsCertificate { server } => write!(
                f,
                "the bundle for {server} holds a host certificate, and the bundles of this request hold none"
            ),
            Self::KeepWithCertificate { server } => write!(
                f,
                "the bundle for {server} keeps the host's certificate, and this request signs a certificate for {server}"
            ),
            Self::CertificateServer { key_id } => write!(
                f,
                "the key ID {key_id} of a certificate is not a server of the policy that a bundle of this request is for"
            ),
            Self::CertificatePrincipals { key_id } => write!(
                f,
                "the principals of the certificate for {key_id} are not the server's name, names and addresses in the policy's order"
            ),
        }
    }
}
