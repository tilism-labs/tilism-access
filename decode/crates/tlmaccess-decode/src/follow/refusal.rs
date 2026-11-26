//! Why `follow` refuses, with the words of signer.md: `bad follow framing`, and `refusing to follow` with the version
//! that the refusal names (signer.md, "`follow`"). None of the texts holds text of the request, so a refusal cannot be
//! made to say anything by it.

use std::fmt;

use super::anchor::AnchorFault;
use crate::policy;
use crate::policy::describe::need::Shortfall;
use crate::refusal::{Cause, Refusal};
use crate::show::counted;
use crate::sshsig;

/// What is wrong with the framing of a request, which signer.md's step 1 answers as `bad follow framing`. The variant
/// says which rule broke, for a caller that tests it, and the text of every variant is the 1 that the spec gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramingFault {
    /// The request is longer than the 16,777,216 bytes that a helper must accept.
    TooLarge,
    /// A chunk length is cut short or runs past the end of its stdin or of its chunk of signatures.
    CutShort,
    /// The last entry has no chunk of signatures.
    NoSignatures,
    /// A chunk of signatures holds no signature, or more than 16.
    SignatureCount,
    /// A signature is empty or longer than 16,384 bytes.
    SignatureSize,
    /// A signature names a namespace that is not `tlmaccess-policy`, `tlmaccess-grants` or
    /// `tlmaccess-grants-delegated`, or whose armor does not say one.
    Namespace,
    /// The signatures of 1 entry name more than 1 namespace.
    MixedNamespaces,
    /// A policy entry comes after a grants entry.
    PolicyAfterGrants,
    /// The first grants entry is a `tlmaccess-grants-delegated` one.
    DelegatedFirst,
    /// More than 64 policy entries.
    TooManyPolicies,
    /// More than 1,024 grants entries.
    TooManyGrants,
}

/// Why a signature of an entry is not accepted: a reason of sshsig.md's own check, or the second check (sshsig.md,
/// "The second check"). The reasons of the second check keep their names from `ssh-keygen`, as that section's last
/// sentence says, whichever check the app makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureFault {
    Sshsig(sshsig::Reason),
    /// The checks of sshsig.md accepted the signature and the second check refused it.
    OpenSshRefused,
    /// The second check gave no verdict, which says nothing about the signature and moves nothing.
    CannotVerify,
}

/// Why an entry of the policy chain is refused, in the order that `policydoc.md`'s "Following the chain" checks it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainStop {
    /// The entry is not the version after the baseline, so that version is missing.
    Missing,
    Signature(SignatureFault),
    /// The entry verified and is no policy document that the reader accepts.
    Document(policy::Fault),
    /// The entry is for another tenant than the version before it.
    Tenant,
    /// The entry's `previous` is not the hash of the version before it.
    Previous,
    /// Fewer distinct admin keys of the version before it signed than its change needs.
    Quorum {
        signed: usize,
        needed: u64,
    },
    /// The change is against the recovery keys, the entry or the version before it has one, and no recovery key of that
    /// version signed, which is always so when it has none.
    Recovery,
    /// The entry changes the admin keys or the threshold, and fewer of its own admin keys, by encoding, signed than its
    /// own threshold.
    OwnQuorum {
        signed: usize,
        needed: u64,
    },
}

/// Why the first policy entry of a request is not the policy that the helper's anchor names (signer.md, "`follow`",
/// step 2), in the order that the checks run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorStop {
    /// The request has entries and no policy entry.
    Missing,
    /// The first policy entry's bytes do not hash to the anchor's hash.
    Hash,
    /// The bytes hash to the anchor's hash and are no policy document that the reader accepts.
    Document(policy::Fault),
    /// The policy is at another version than the anchor's.
    Version,
    /// The policy is for another tenant than the anchor's.
    Tenant,
}

/// Why `follow` refuses a request, or stops part of the way through it. What an earlier step moved stays moved
/// (signer.md, "`follow`").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FollowRefusal {
    Framing(FramingFault),
    /// The helper holds no baseline, so it has no keys to verify the first entry with.
    NoBaseline,
    /// The helper holds an anchor and no baseline, and the first policy entry is not the policy that the anchor names.
    /// `version` is the anchor's.
    Anchor {
        version: u64,
        stop: AnchorStop,
    },
    /// The baseline that the app gave, or the one before it, is not what its head says.
    Baseline(Refusal),
    /// The values that the app gave as its anchor are not an anchor that a device token spells.
    HeldAnchor(AnchorFault),
    /// An entry of the chain is refused. `version` is the version that the walk expected or refused.
    Chain {
        version: u64,
        stop: ChainStop,
    },
    /// An entry at the baseline's version is another document than the baseline, and step 4 does not take it up, so it
    /// is a fork (signer.md, "`follow`", step 3). `version` is the entry's, which is the baseline's. This is the only
    /// refusal that names a fork: `tilism` reads it as final, so a refusal for any other reason, including an entry
    /// that step 4 takes up and that fails its checks, must never read as it.
    Fork {
        version: u64,
    },
    /// The baseline is an unmatched recovery baseline, and an entry is at its version with another hash or above it
    /// (signer.md, "`follow`", step 4). `version` is the baseline's. It names no fork, because with no baseline before
    /// it the helper can't tell a coordinator that did not take its recovery publish from one that serves a fork, and
    /// it can be retried.
    UnconfirmedRecovery {
        version: u64,
    },
}

impl From<Shortfall> for ChainStop {
    fn from(shortfall: Shortfall) -> Self {
        match shortfall {
            Shortfall::Quorum { signed, needed } => Self::Quorum { signed, needed },
            Shortfall::Recovery => Self::Recovery,
            Shortfall::OwnQuorum { signed, needed } => Self::OwnQuorum { signed, needed },
        }
    }
}

impl fmt::Display for SignatureFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sshsig(reason) => write!(f, "{reason}"),
            Self::OpenSshRefused => f.write_str(
                "OpenSSHRefused: the second check refused a signature that the checks of sshsig.md accepted",
            ),
            Self::CannotVerify => f.write_str(
                "CannotVerify: the second check gave no verdict, so the signature is not accepted",
            ),
        }
    }
}

impl fmt::Display for ChainStop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("is missing"),
            Self::Signature(fault) => write!(f, "is refused by its signatures, {fault}"),
            Self::Document(fault) => write!(
                f,
                "is not a policy document that the reader accepts, {fault}"
            ),
            Self::Tenant => f.write_str("is for another tenant than the version before it"),
            Self::Previous => f.write_str("does not name the hash of the version before it"),
            Self::Quorum { signed, needed } => write!(
                f,
                "has {} of the admin keys of the version before it, and its change needs {needed}",
                counted(*signed, "signature", "signatures").as_str(),
            ),
            Self::Recovery => f.write_str(
                "has no signature of a recovery key of the version before it, and its change is against the recovery keys, which no recovery key can ever sign when that version has none",
            ),
            Self::OwnQuorum { signed, needed } => write!(
                f,
                "has {} of its own admin keys, and its new admin keys or threshold need {needed}",
                counted(*signed, "signature", "signatures").as_str(),
            ),
        }
    }
}

impl fmt::Display for AnchorStop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("is not in the request, which has no policy entry"),
            Self::Hash => {
                f.write_str("is not the first policy entry, whose bytes hash to another hash")
            }
            Self::Document(fault) => write!(
                f,
                "has its hash in the first policy entry, which is not a policy document that the reader accepts, {fault}"
            ),
            Self::Version => f.write_str(
                "has its hash in the first policy entry, which is a policy at another version",
            ),
            Self::Tenant => f.write_str(
                "has its hash in the first policy entry, which is a policy for another tenant than the anchor's",
            ),
        }
    }
}

impl fmt::Display for FollowRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Framing(_) => f.write_str("bad follow framing"),
            Self::NoBaseline => f.write_str(
                "refusing to follow: this helper holds no baseline, so it has no keys to verify the first entry with",
            ),
            Self::Anchor { version, stop } => {
                write!(f, "refusing to follow: the anchor's policy version {version} {stop}")
            }
            Self::Baseline(refusal) => write!(
                f,
                "refusing to follow: the baseline that the app holds cannot be trusted, {}",
                Cause(refusal)
            ),
            Self::HeldAnchor(fault) => {
                write!(f, "refusing to follow: the anchor that the app holds cannot be used, {fault}")
            }
            Self::Chain { version, stop } => {
                write!(f, "refusing to follow: policy version {version} {stop}")
            }
            Self::Fork { version } => write!(f, "refusing to follow: fork at {version}"),
            Self::UnconfirmedRecovery { version } => {
                write!(f, "refusing to follow: unconfirmed recovery at {version}")
            }
        }
    }
}

impl std::error::Error for FollowRefusal {}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// A number for each variant of `FollowRefusal`. The match has no wildcard, so a new variant does not compile until
    /// it is numbered here, and `KINDS` then has to grow with it.
    const fn kind(refusal: &FollowRefusal) -> usize {
        match refusal {
            FollowRefusal::Framing(_) => 0,
            FollowRefusal::NoBaseline => 1,
            FollowRefusal::Anchor { .. } => 2,
            FollowRefusal::Baseline(_) => 3,
            FollowRefusal::HeldAnchor(_) => 4,
            FollowRefusal::Chain { .. } => 5,
            FollowRefusal::Fork { .. } => 6,
            FollowRefusal::UnconfirmedRecovery { .. } => 7,
        }
    }
    const KINDS: usize = 8;

    /// A number for each variant of `ChainStop`, on the same terms as `kind`.
    const fn chain_kind(stop: &ChainStop) -> usize {
        match stop {
            ChainStop::Missing => 0,
            ChainStop::Signature(_) => 1,
            ChainStop::Document(_) => 2,
            ChainStop::Tenant => 3,
            ChainStop::Previous => 4,
            ChainStop::Quorum { .. } => 5,
            ChainStop::Recovery => 6,
            ChainStop::OwnQuorum { .. } => 7,
        }
    }
    const CHAIN_KINDS: usize = 8;

    fn chain_stops() -> Vec<ChainStop> {
        vec![
            ChainStop::Missing,
            ChainStop::Signature(SignatureFault::Sshsig(sshsig::Reason::BadSignature)),
            ChainStop::Signature(SignatureFault::OpenSshRefused),
            ChainStop::Signature(SignatureFault::CannotVerify),
            ChainStop::Document(policy::Fault::invalid("a rule of the format")),
            ChainStop::Tenant,
            ChainStop::Previous,
            ChainStop::Quorum {
                signed: 1,
                needed: 2,
            },
            ChainStop::Recovery,
            ChainStop::OwnQuorum {
                signed: 1,
                needed: 2,
            },
        ]
    }

    fn anchor_stops() -> Vec<AnchorStop> {
        vec![
            AnchorStop::Missing,
            AnchorStop::Hash,
            AnchorStop::Document(policy::Fault::invalid("a rule of the format")),
            AnchorStop::Version,
            AnchorStop::Tenant,
        ]
    }

    fn framing_faults() -> [FramingFault; 11] {
        [
            FramingFault::TooLarge,
            FramingFault::CutShort,
            FramingFault::NoSignatures,
            FramingFault::SignatureCount,
            FramingFault::SignatureSize,
            FramingFault::Namespace,
            FramingFault::MixedNamespaces,
            FramingFault::PolicyAfterGrants,
            FramingFault::DelegatedFirst,
            FramingFault::TooManyPolicies,
            FramingFault::TooManyGrants,
        ]
    }

    /// Every refusal that `follow` gives, at least 1 value of each variant and of each of the variants inside it.
    fn every_refusal() -> Vec<FollowRefusal> {
        let mut all = vec![
            FollowRefusal::NoBaseline,
            FollowRefusal::Baseline(Refusal::EmptyInput),
            FollowRefusal::HeldAnchor(AnchorFault::Tenant),
            FollowRefusal::HeldAnchor(AnchorFault::HashLength),
            FollowRefusal::Fork { version: 3 },
            FollowRefusal::UnconfirmedRecovery { version: 3 },
        ];
        all.extend(framing_faults().map(FollowRefusal::Framing));
        all.extend(
            anchor_stops()
                .into_iter()
                .map(|stop| FollowRefusal::Anchor { version: 3, stop }),
        );
        all.extend(
            chain_stops()
                .into_iter()
                .map(|stop| FollowRefusal::Chain { version: 3, stop }),
        );
        all
    }

    #[test]
    fn the_list_of_refusals_holds_every_variant() {
        let kinds: BTreeSet<_> = every_refusal().iter().map(kind).collect();
        assert_eq!(kinds, (0..KINDS).collect());
        let stops: BTreeSet<_> = chain_stops().iter().map(chain_kind).collect();
        assert_eq!(stops, (0..CHAIN_KINDS).collect());
    }

    #[test]
    fn no_refusal_of_follow_but_the_fork_names_a_fork() {
        let named: Vec<_> = every_refusal()
            .into_iter()
            .filter(|refusal| refusal.to_string().to_lowercase().contains("fork"))
            .collect();
        assert_eq!(named, [FollowRefusal::Fork { version: 3 }]);
    }
}
