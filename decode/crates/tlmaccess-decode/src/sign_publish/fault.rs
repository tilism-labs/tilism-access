//! The rules of `sign-publish`, `sign-first-publish` and `sign-recovery-publish` that no 1 document breaks (signer.md,
//! "The checks", "Bundles", "Host-key pairs" and "`sign-recovery-publish`"). The rules of a document are the refusals of
//! that document's reader, and a request refused for any of them answers with the words of its subcommand in front.

use std::fmt;

use super::{MoveFault, RecordsFault};
use crate::follow::SignatureFault;
use crate::policy::describe::need::Shortfall;
use crate::show::counted;
use crate::text::Quoted;

/// The call that gives this device a first baseline from a publish that adds its key, which the faults that such calls
/// share name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryCall {
    /// `sign-recovery-publish`.
    Recovery,
    /// `sign-move-publish`.
    Move,
}

impl fmt::Display for RecoveryCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Recovery => "recovery publish",
            Self::Move => "move publish",
        })
    }
}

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
    /// `sign-first-publish` of a bundle for `server` that has a `previous`, and a server's first grants document has
    /// none (signer.md, "`sign-first-publish`", step 2), so the bundle can only follow a grants document of an account
    /// that exists already.
    FirstBundlePrevious { server: Quoted },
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
    /// The helper answers `seal-pub`, and a first or recovery policy gives this device's own read key no `seal_key` or
    /// another one than the answer.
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
    /// The dropped keys' records break a check of signer.md's "The dropped keys' records".
    Carry(RecordsFault),
    /// The move publish breaks a check of its head, its change from the head or its signatures (signer.md,
    /// "`sign-move-publish`", step 3).
    Move(MoveFault),
    /// The policy that this machine holds is an unmatched recovery baseline, at the version `baseline`, which every sign
    /// refuses until a `follow` matches it (signer.md, "The checks"). It is the cause of that refusal for `sign` and for
    /// every batch, and names no fork, because nothing says that the chain holds another version there.
    UnconfirmedRecovery { baseline: u64 },
    /// [`PublishFault::UnconfirmedRecovery`] for a move baseline, which names the move publish that stored it (signer.md,
    /// "Notation").
    UnconfirmedMove { baseline: u64 },
    /// `call` while this device holds the anchor of a device invite, which is the only first baseline that it may take
    /// then (signer.md, "`sign-recovery-publish`", step 2).
    RecoveryAnchorHeld { call: RecoveryCall },
    /// `call` while this device holds a policy that is not an unmatched recovery baseline, which is the only policy that
    /// `call` may replace.
    RecoveryBaselineHeld { call: RecoveryCall },
    /// `call` while this device holds a policy and the app gave no origin for it, so nothing says whether `call` may
    /// replace it.
    RecoveryNoOrigin { call: RecoveryCall },
    /// The policy of `call` is at version 1, which only `sign-first-publish` signs.
    RecoveryVersion1 { call: RecoveryCall },
    /// The policy of `call` has an `admin_threshold` of `threshold`, and it must be 1, so that the helper's signature with
    /// the 1 that the request carries can publish it.
    RecoveryThreshold { call: RecoveryCall, threshold: u64 },
    /// The policy's chunk of signatures holds no signature by a recovery key of the policy that both checks of sshsig.md
    /// accept, for the reason `fault`.
    RecoverySignature(SignatureFault),
    /// The policy of a call that gives this device its first baseline lists this device's key, or its FIDO twin, as the
    /// admin key `label` of kind `recovery` (signer.md, "`sign-first-publish`", step 2). A recovery key is the owner's
    /// offline key, and a device key listed as one would let this device alone meet a recovery count.
    HelperKeyRecovery { label: Quoted },
    /// The policy of `sign-first-publish` is for the held tenant `tenant`, whose chain may hold this device's key
    /// (signer.md, "`sign-first-publish`", step 2). Its first baseline comes by a device invite, a recovery or a move.
    HeldTenant { tenant: Quoted },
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
    #[expect(
        clippy::too_many_lines,
        reason = "1 arm per fault and no catch-all, so that a new fault has to choose its text"
    )]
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
            Self::FirstBundlePrevious { server } => write!(
                f,
                "the grants for server {server} have a previous, and a server's first grants document has none"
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
            Self::Carry(fault) => write!(f, "{fault}"),
            Self::Move(fault) => write!(f, "{fault}"),
            Self::UnconfirmedRecovery { baseline } => write!(
                f,
                "the policy that this machine holds is its recovery publish at version {baseline}, which no follow has matched to the chain yet"
            ),
            Self::UnconfirmedMove { baseline } => write!(
                f,
                "the policy that this machine holds is its move publish at version {baseline}, which no follow has matched to the chain yet"
            ),
            Self::HelperKeyRecovery { label } => write!(
                f,
                "the policy lists this device's key as the recovery key {label}, and a recovery key is the owner's offline key, so this device alone would meet a recovery count"
            ),
            Self::HeldTenant { tenant } => write!(
                f,
                "this device has held the account {tenant}, whose chain may hold this device's key, and a device whose key an account already holds takes its first baseline by a device invite, a recovery or a move"
            ),
            Self::RecoveryAnchorHeld { call } => write!(
                f,
                "this device holds the anchor of a device invite, and a {call} gives no first baseline beside it"
            ),
            Self::RecoveryBaselineHeld { call } => write!(
                f,
                "this device holds a policy that is no unmatched recovery baseline, and a {call} replaces only that"
            ),
            Self::RecoveryNoOrigin { call } => write!(
                f,
                "this device holds a policy and does not say how it came to hold it, so a {call} can't tell whether it may replace it"
            ),
            Self::RecoveryVersion1 { call } => write!(
                f,
                "the {call} is at version 1, and it must be at version 2 or later"
            ),
            Self::RecoveryThreshold { call, threshold } => write!(
                f,
                "the {call} has an admin_threshold of {threshold}, and it must be 1"
            ),
            Self::RecoverySignature(fault) => write!(
                f,
                "the policy's chunk of signatures holds no signature of its recovery keys that both checks accept, {fault}"
            ),
        }
    }
}
