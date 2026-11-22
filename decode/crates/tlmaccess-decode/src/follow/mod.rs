//! `follow` (signer.md, "`follow`"): the policy chain that other devices of the owner published, walked from this Mac's
//! baseline, and the grants documents that the bundles of the next publish follow.
//!
//! The core stores nothing. The app holds the baseline and the bases, gives the baseline and the request to [`follow`],
//! and stores what the answer says. The steps of signer.md are:
//!
//! 1. `frame` holds the request to its framing and its caps before anything is decoded.
//! 2. With no baseline, an empty request answers `policy none` and any other is refused.
//! 3. `chain` walks the policy entries from the baseline, verifying each with the admin keys of the version before it.
//!    The baseline moves to an entry only after both checks of its signatures, the decoder's own and the app's
//!    [`SecondVerifier`], have passed.
//! 4. `chain` also lets an entry replace this Mac's own unpublished version.
//! 5. The answer says whether the baseline moved, and the app then drops every base it holds.
//! 6. `bases` reads the grants entries in runs, and gives the base of each server whose run passes.
//! 7. Each version that step 3 or 4 stored comes back as a [`Crossed`], with what it changed against the version before
//!    it, for the next approval to show.
//! 8. [`Followed::answer`] is the answer line.
//!
//! A refusal does not undo what an earlier entry moved, so [`Followed`] carries the baseline that the walk reached and
//! the refusal together.
//!
//! The words of the refusals are signer.md's (`refusal`). Reuse: the policy reader and `Stored` read and hold the
//! baseline, `need` and the policy describer's change report give what each crossed version needs and changed,
//! `sshsig::accepted_quorum` verifies the signatures, and `Head` hashes and names the documents.

mod bases;
mod chain;
mod delegated;
mod frame;
mod refusal;
mod verify;

use self::chain::Held;
use crate::description::Detail;
use crate::head::{BundleHead, PolicyHead};
use crate::names::hash_text;
use crate::text::Text;

pub use frame::FOLLOW_LIMIT;
pub use refusal::{ChainStop, FollowRefusal, FramingFault, SignatureFault};
pub use verify::{SecondVerifier, Verdict};

/// The policy that a helper holds as its baseline, and how it came to hold it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Baseline {
    pub head: PolicyHead,
    pub origin: Origin,
}

/// How this Mac came to hold its baseline, which step 4 reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// A version that `follow` verified, which another device published.
    Followed,
    /// A version that this Mac signed. Step 4 may replace it when the coordinator took another device's version at its
    /// place.
    Signed {
        /// The baseline before this one, which the replacement is checked as the version after. It is `None` for a
        /// first policy.
        before: Option<PolicyHead>,
        /// Whether an entry of a `follow` has had this document's hash since this Mac signed it. Once the coordinator
        /// holds the version, it is no longer unpublished.
        matched: bool,
    },
}

/// A version of the policy that `follow` crossed, and what it changed against the version before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crossed {
    version: u64,
    hash: String,
    change: Text,
    details: Vec<Detail>,
}

impl Crossed {
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The hash of the version as a document writes a `previous`, `sha256:` and 64 lower-case hexadecimal digits.
    #[must_use]
    pub fn hash(&self) -> &str {
        &self.hash
    }

    /// The change sentence that a policy approval reads, against the version before this one.
    #[must_use]
    pub fn change(&self) -> &str {
        self.change.as_str()
    }

    /// The rows of the details view, in the order of their kinds.
    #[must_use]
    pub fn details(&self) -> &[Detail] {
        &self.details
    }
}

/// The version of this Mac that step 4 replaced, which the next approval names as not published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replaced {
    version: u64,
    hash: String,
}

impl Replaced {
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The hash of the version, written as [`Crossed::hash`] writes it.
    #[must_use]
    pub fn hash(&self) -> &str {
        &self.hash
    }
}

/// The grants document that the app holds as the base of 1 server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Base {
    server: String,
    head: BundleHead,
}

impl Base {
    #[must_use]
    pub fn server(&self) -> &str {
        &self.server
    }

    /// The base, with [`BundleHead::delegated`] set from the namespace of its armor.
    #[must_use]
    pub fn head(&self) -> &BundleHead {
        &self.head
    }
}

/// What the walk has done so far, which a refusal leaves as it is.
#[derive(Default)]
struct Progress<'a> {
    /// The baseline now, or `None` when there is none or it could not be opened.
    held: Option<Held<'a>>,
    moved: bool,
    crossed: Vec<Crossed>,
    replaced: Option<Replaced>,
    bases: Vec<Base>,
}

/// What `follow` did with a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Followed {
    baseline: Option<Baseline>,
    moved: bool,
    crossed: Vec<Crossed>,
    replaced: Option<Replaced>,
    bases: Vec<Base>,
    refusal: Option<FollowRefusal>,
}

impl Followed {
    /// The baseline after the call, which the app stores, and `None` when there is none. A refusal at version N leaves
    /// the baseline that the entries before N reached.
    #[must_use]
    pub fn baseline(&self) -> Option<&Baseline> {
        self.baseline.as_ref()
    }

    /// Whether the baseline moved, in which case the app drops every base that it holds (step 5) and then stores
    /// [`Followed::bases`].
    #[must_use]
    pub fn moved(&self) -> bool {
        self.moved
    }

    /// The versions that the call stored, oldest first, which the app keeps until the owner approves a `sign-publish` or
    /// a `sign-host-certs` that showed them (step 7).
    #[must_use]
    pub fn crossed(&self) -> &[Crossed] {
        &self.crossed
    }

    /// The version of this Mac that another device's version took the place of (step 4), if there was one.
    #[must_use]
    pub fn replaced(&self) -> Option<&Replaced> {
        self.replaced.as_ref()
    }

    /// The base of each server whose run passed (step 6). The app stores each, in place of the one it held for that
    /// server. A refusal gives none, because step 6 runs after the policy walk.
    #[must_use]
    pub fn bases(&self) -> &[Base] {
        &self.bases
    }

    /// Why the request was refused, or `None` when every step passed.
    #[must_use]
    pub fn refusal(&self) -> Option<&FollowRefusal> {
        self.refusal.as_ref()
    }

    /// The answer line of step 8, `policy <version> <hash>` or `policy none`, which the helper prints when the call
    /// passed. It is `None` after a refusal, which exits with the refusal's text instead.
    #[must_use]
    pub fn answer(&self) -> Option<String> {
        if self.refusal.is_some() {
            return None;
        }
        Some(match &self.baseline {
            Some(baseline) => format!(
                "policy {} {}",
                baseline.head.version(),
                hash_text(baseline.head.hash())
            ),
            None => "policy none".to_owned(),
        })
    }
}

/// Follows the policy chain from `baseline` through the entries of `stdin`, and reads the grants entries after them.
///
/// `stdin` is the helper's whole input, at most [`FOLLOW_LIMIT`] bytes, and a longer one is refused as framing. The
/// caller stops reading at that many bytes plus 1. `verifier` is the second check of each signature that sshsig.md's
/// rules accepted, and runs before the baseline moves.
///
/// Nothing is stored here. The result says what the app stores, and a refusal is part of it, because the entries before
/// the one that was refused have moved the baseline.
#[must_use]
pub fn follow(
    baseline: Option<&Baseline>,
    stdin: &[u8],
    verifier: &dyn SecondVerifier,
) -> Followed {
    let mut progress = Progress::default();
    let refusal = run(&mut progress, baseline, stdin, verifier).err();
    Followed {
        // A baseline that could not be opened is still the baseline that the app holds.
        baseline: progress
            .held
            .map(Held::into_baseline)
            .or_else(|| baseline.cloned()),
        moved: progress.moved,
        crossed: progress.crossed,
        replaced: progress.replaced,
        bases: progress.bases,
        refusal,
    }
}

fn run<'a>(
    progress: &mut Progress<'a>,
    baseline: Option<&'a Baseline>,
    stdin: &[u8],
    verifier: &dyn SecondVerifier,
) -> Result<(), FollowRefusal> {
    let entries = frame::read(stdin).map_err(FollowRefusal::Framing)?;
    progress.held = baseline.map(Held::open).transpose()?;
    if progress.held.is_none() {
        return if entries.is_empty() {
            Ok(())
        } else {
            Err(FollowRefusal::NoBaseline)
        };
    }
    chain::walk(progress, &entries.policy, verifier)?;
    if let Some(held) = &progress.held {
        progress.bases = bases::read(held.stored.doc(), &entries.grants, verifier);
    }
    Ok(())
}
