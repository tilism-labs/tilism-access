//! The rules of `sign-publish` and `sign-first-publish` that no 1 document breaks (signer.md, "The checks", "Bundles"
//! and "Host-key pairs"). The rules of a document are the refusals of that document's reader, and a request refused for
//! any of them answers with the words of its subcommand in front.

use std::fmt;

use crate::policy::describe::need::Shortfall;
use crate::show::counted;
use crate::text::Quoted;

/// What a `sign-publish` request breaks that is a rule of the request and no fault of a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishFault {
    /// This machine holds no policy, so there is no baseline for the pair to follow. The first publish has its own
    /// subcommand.
    NoBaseline,
    /// `sign-first-publish` of a machine that holds a policy, which no first publish can follow.
    BaselineHeld,
    /// `sign-first-publish` of a policy that is not version 1, which `version` is the version of.
    NotFirst { version: u64 },
    /// The policy is more than 1 version after the baseline, which `baseline` is the version of, so that the owner sees
    /// which versions this machine has not followed.
    NotNext { baseline: u64 },
    /// The policy is at the baseline's version or below it, which `baseline` is the version of, so that no version lies
    /// in between and the owner sees which version the publish has to be.
    NotNewer { baseline: u64 },
    /// The change needs more than the 1 signature that a publish of a single key carries (policydoc.md, "How many
    /// signatures a change needs").
    NeedsQuorum { signatures: u64 },
    /// The change is against the recovery keys, the policy or the one that this machine holds has one, and this call's
    /// key is not a recovery key of the one held, which no key is when it has none (policydoc.md, "Recovery keys").
    NeedsRecovery,
    /// The change of the admin keys or the threshold needs `signatures` of the policy's own admin keys, by encoding, and
    /// this call's key gives `signed` of them, which is 0 when the policy does not list it.
    NeedsOwnKeys { signed: usize, signatures: u64 },
    /// The helper answers `seal-pub`, and the policy gives this device's own read key a `seal_key` that is neither the
    /// one of the baseline, which `baseline` is the version of, nor the answer. An absent one is a value.
    SealKeyNotKept { baseline: u64 },
    /// The helper answers `seal-pub`, and the first policy gives this device's own read key no `seal_key` or another
    /// one than the answer.
    SealKeyNotAnswered,
    /// The request carries more bundles than the policy has servers.
    TooManyBundles { bundles: usize, servers: usize },
    /// Two bundles are for the same server.
    DuplicateBundle { server: Quoted },
    /// A bundle pair comes after a host-key pair.
    BundleAfterHostKey,
    /// A host key document is for another tenant than the policy's.
    HostKeyTenant,
    /// A host key document names a server that the policy does not have.
    HostKeyServer { server: Quoted },
    /// Two host key documents name the same server.
    DuplicateHostKey { server: Quoted },
    /// A bundle's `host_cert` is not 1 that `sign-host-certs` signed, by the hash of its bytes to sign.
    HostCertNotRecorded { server: Quoted },
    /// A bundle's `host_cert` is in the record, and its signature does not verify under this call's key.
    HostCertSignature { server: Quoted },
    /// A bundle's `host_cert` is in the record and verifies, and its key ID is not the bundle's server.
    HostCertServer { server: Quoted },
}

impl From<Shortfall> for PublishFault {
    fn from(shortfall: Shortfall) -> Self {
        match shortfall {
            Shortfall::Quorum { needed, .. } => Self::NeedsQuorum { signatures: needed },
            Shortfall::Recovery => Self::NeedsRecovery,
            Shortfall::OwnQuorum { signed, needed } => Self::NeedsOwnKeys {
                signed,
                signatures: needed,
            },
        }
    }
}

impl fmt::Display for PublishFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoBaseline => f.write_str(
                "this machine holds no policy, and a publish after the first follows the policy that it holds",
            ),
            Self::BaselineHeld => f.write_str(
                "this machine holds a policy, and a first publish has none before it",
            ),
            Self::NotFirst { version } => write!(
                f,
                "the policy is version {version}, and a first publish is version 1"
            ),
            Self::NotNext { baseline } => write!(
                f,
                "the policy is not the next version after the version {baseline} that this machine holds, so the versions in between have not been followed"
            ),
            Self::NotNewer { baseline } => write!(
                f,
                "the policy is not newer than the version {baseline} that this machine holds, and a publish is the next version after it"
            ),
            Self::NeedsQuorum { signatures } => write!(
                f,
                "the change needs {signatures} admin signatures of the policy that this machine holds, and a publish carries 1"
            ),
            Self::NeedsRecovery => f.write_str(
                "the change is against the recovery keys of the policy that this machine holds and needs 1 of them, which this key is not, and no recovery key can ever sign it when that policy has none",
            ),
            Self::NeedsOwnKeys { signed, signatures } => write!(
                f,
                "the change of the admin keys or the threshold needs {} of the policy's own admin keys, and this key gives {signed}",
                counted(*signatures, "signature", "signatures").as_str(),
            ),
            Self::SealKeyNotKept { baseline } => write!(
                f,
                "the policy gives this device's read key a seal key that is neither the one of the version {baseline} that this machine holds nor the one that this helper holds"
            ),
            Self::SealKeyNotAnswered => f.write_str(
                "the policy gives this device's read key no seal key, or one other than the one that this helper holds",
            ),
            Self::TooManyBundles { bundles, servers } => write!(
                f,
                "the request carries {} and the policy has {}",
                counted(*bundles, "bundle", "bundles").as_str(),
                counted(*servers, "server", "servers").as_str(),
            ),
            Self::DuplicateBundle { server } => {
                write!(f, "2 bundles are for the server {server}")
            }
            Self::BundleAfterHostKey => {
                f.write_str("a bundle comes after a host key document")
            }
            Self::HostKeyTenant => {
                f.write_str("a host key document is for another tenant than the policy's")
            }
            Self::HostKeyServer { server } => {
                write!(f, "a host key document is for {server}, which is no server of the policy")
            }
            Self::DuplicateHostKey { server } => {
                write!(f, "2 host key documents are for the server {server}")
            }
            Self::HostCertNotRecorded { server } => write!(
                f,
                "the host certificate of the bundle for {server} is not 1 that this helper signed in sign-host-certs"
            ),
            Self::HostCertSignature { server } => write!(
                f,
                "the signature of the host certificate of the bundle for {server} does not verify under this key"
            ),
            Self::HostCertServer { server } => write!(
                f,
                "the host certificate of the bundle for {server} has a key ID that is not {server}, which is the name of its server"
            ),
        }
    }
}
