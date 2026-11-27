//! `follow` (signer.md, "`follow`"): the policy chain that other devices of the owner published, walked from this Mac's
//! baseline, and the grants documents that the bundles of the next publish follow.
//!
//! The core stores nothing. The app holds the baseline and the bases, gives the baseline and the request to [`follow`],
//! and stores what the answer says. The steps of signer.md are:
//!
//! 1. `frame` holds the request to its framing and its caps before anything is decoded.
//! 2. With no baseline and no anchor, an empty request answers `policy none` and any other is refused. With an anchor
//!    ([`follow_anchor`]), an empty request answers `anchor`, and otherwise `anchor` takes the first policy entry as the
//!    baseline when it is the policy that the anchor names.
//! 3. `chain` walks the policy entries from the baseline, verifying each with the admin keys of the version before it.
//!    The baseline moves to an entry only after both checks of its signatures, the decoder's own and the app's
//!    [`SecondVerifier`], have passed.
//! 4. `chain` also lets an entry replace this Mac's own unpublished version, and holds an unmatched recovery baseline
//!    until an entry with its own bytes matches it.
//! 5. The answer says whether the baseline moved, and the app then drops every base it holds.
//! 6. `bases` reads the grants entries in runs, and gives the base of each server whose run passes. Under an unmatched
//!    recovery baseline, a move baseline included, it reads none.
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

mod anchor;
mod bases;
mod chain;
mod delegated;
mod frame;
mod refusal;

use self::chain::Held;
use crate::description::Detail;
use crate::head::{BundleHead, PolicyHead};
use crate::names::hash_text;
use crate::text::Text;

pub use crate::signed_entry::{SecondVerifier, Verdict};
pub use anchor::{Anchor, AnchorFault};
pub use frame::FOLLOW_LIMIT;
pub use refusal::{AnchorStop, ChainStop, FollowRefusal, FramingFault, SignatureFault};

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
    /// A version that this Mac signed by `sign-recovery-publish`, which has no baseline before it (signer.md,
    /// "Notation"). While it is unmatched, step 4 refuses every entry at its version with another hash and every entry
    /// above it, and [`crate::decode`] signs nothing on it, because nothing has shown that the chain holds it.
    Recovery {
        /// Whether an entry of a `follow` has had this document's bytes since this Mac signed it. Only such an entry
        /// sets it, never a version that this baseline's own admin keys verify.
        matched: bool,
    },
    /// A version that this Mac signed by `sign-move-publish`, which has no baseline before it. It is a recovery baseline
    /// for every rule of signer.md ("Notation"), and only `forget-first-publish` and the cause of a refused sign word it
    /// as the move publish that it is.
    Move {
        /// Whether an entry of a `follow` has had this document's bytes since this Mac signed it, as for
        /// [`Origin::Recovery`].
        matched: bool,
    },
}

impl Origin {
    /// Whether this is a recovery baseline, a move baseline included, that no entry of a `follow` has matched since it
    /// was stored (signer.md, "Notation"), the 1 answer to that question for every rule that reads it. The match has no
    /// catch-all, so that a new origin has to say whether it holds the helper.
    pub(crate) const fn is_unmatched_recovery(&self) -> bool {
        match self {
            Self::Recovery { matched } | Self::Move { matched } => !*matched,
            Self::Followed | Self::Signed { .. } => false,
        }
    }

    /// Whether this baseline is a version 1 that the helper signed with no baseline before it, which is the only
    /// baseline that the held tenants leave out and the only version 1 that `forget-first-publish` clears (signer.md,
    /// "Notation"). `sign-first-publish` stores it, and so does a plain `sign --message-stdin` of a version 1 when
    /// nothing is stored. `sign-publish` always stores a `before`, and recovery and move baselines have origins of
    /// their own, so `before: None` says it, and so does a baseline that an earlier binary stored. The rule for the
    /// app's held tenants is on `Decoded::policy_tenant` of the `tlmaccess-decode-ffi` crate.
    pub(crate) const fn is_own_first_publish(&self) -> bool {
        matches!(self, Self::Signed { before: None, .. })
    }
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
    /// The `tenant` of the document that `baseline` holds, when the call opened it.
    baseline_tenant: Option<String>,
    moved: bool,
    crossed: Vec<Crossed>,
    replaced: Option<Replaced>,
    bases: Vec<Base>,
    /// The anchor that the call started from, which [`follow`] never has.
    anchor: Option<Anchor>,
    refusal: Option<FollowRefusal>,
}

impl Followed {
    /// The anchor that [`Followed::baseline`] came from, when this call took the baseline from it (step 2). The app keeps
    /// its 3 values with the baseline, clears the anchor that it held and clears the values when it clears the baseline
    /// (signer.md, "Notation"). It is set after a refusal of an entry after the anchor's, because the anchor's entry was
    /// still taken. It is `None` when the call started from a baseline, and when it started from an anchor and took no
    /// policy, in which case the app still holds the anchor.
    #[must_use]
    pub fn from_anchor(&self) -> Option<&Anchor> {
        self.baseline.as_ref().and(self.anchor.as_ref())
    }

    /// The baseline after the call, which the app stores, and `None` when there is none. A refusal at version N leaves
    /// the baseline that the entries before N reached.
    #[must_use]
    pub fn baseline(&self) -> Option<&Baseline> {
        self.baseline.as_ref()
    }

    /// The `tenant` of the document that [`Followed::baseline`] holds, so that the app parses no policy to add it to its
    /// held tenants ([`crate::Context::with_held_tenants`]). When it stores the baseline, the app adds this tenant in the
    /// same step, unless the origin is [`Origin::Signed`] with `before: None`, which `sign-first-publish` stored and the
    /// held tenants leave out (signer.md, "Notation"). It is `None` when the call never opened the baseline, which is a
    /// request that fails framing and a baseline that does not open, and then `baseline` is the one that the app gave,
    /// whose tenant the app holds already.
    #[must_use]
    pub fn baseline_tenant(&self) -> Option<&str> {
        self.baseline_tenant.as_deref()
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
    /// server. A refusal gives none, because step 6 runs after the policy walk, and so does a baseline after the walk
    /// that is an unmatched recovery baseline, a move baseline included.
    #[must_use]
    pub fn bases(&self) -> &[Base] {
        &self.bases
    }

    /// Why the request was refused, or `None` when every step passed.
    #[must_use]
    pub fn refusal(&self) -> Option<&FollowRefusal> {
        self.refusal.as_ref()
    }

    /// The answer line of step 8, which the helper prints when the call passed: `policy <version> <hash>` for the
    /// baseline after the call, `recovery <version> <hash>` in its place when that baseline is an unmatched recovery
    /// baseline, a move baseline included, `anchor <version> <hash>` for an anchor that took no policy, or `policy
    /// none`. It is `None` after a refusal, which exits with the refusal's text instead.
    #[must_use]
    pub fn answer(&self) -> Option<String> {
        if self.refusal.is_some() {
            return None;
        }
        Some(match (&self.baseline, &self.anchor) {
            (Some(baseline), _) => format!(
                "{} {} {}",
                if baseline.origin.is_unmatched_recovery() {
                    "recovery"
                } else {
                    "policy"
                },
                baseline.head.version(),
                hash_text(baseline.head.hash())
            ),
            (None, Some(anchor)) => anchor.answer(),
            (None, None) => "policy none".to_owned(),
        })
    }
}

/// Where a call starts: the baseline that the app holds, or none, or the anchor that it holds in place of a baseline.
#[derive(Clone, Copy)]
enum Start<'a> {
    Baseline(Option<&'a Baseline>),
    Anchor(&'a Anchor),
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
    followed(Start::Baseline(baseline), stdin, verifier)
}

/// [`follow`] for an app that holds `anchor` and no baseline. An empty request answers `anchor`. Any other request is
/// refused, naming the anchor's version, unless its first policy entry hashes to the anchor's hash and is a policy at the
/// anchor's version for the anchor's tenant. That entry then becomes the baseline without its signatures being verified,
/// the walk goes on from it through the rest of the request as [`follow`]'s does, and [`Followed::from_anchor`] gives
/// the anchor back for the app to store with the baseline.
#[must_use]
pub fn follow_anchor(anchor: &Anchor, stdin: &[u8], verifier: &dyn SecondVerifier) -> Followed {
    followed(Start::Anchor(anchor), stdin, verifier)
}

fn followed(start: Start<'_>, stdin: &[u8], verifier: &dyn SecondVerifier) -> Followed {
    let mut progress = Progress::default();
    let refusal = run(&mut progress, start, stdin, verifier).err();
    let (given, anchor) = match start {
        Start::Baseline(baseline) => (baseline, None),
        Start::Anchor(anchor) => (None, Some(anchor.clone())),
    };
    let baseline_tenant = progress
        .held
        .as_ref()
        .map(|held| held.stored.doc().tenant.clone());
    Followed {
        // A baseline that could not be opened is still the baseline that the app holds.
        baseline: progress
            .held
            .map(Held::into_baseline)
            .or_else(|| given.cloned()),
        baseline_tenant,
        moved: progress.moved,
        crossed: progress.crossed,
        replaced: progress.replaced,
        bases: progress.bases,
        anchor,
        refusal,
    }
}

fn run<'a>(
    progress: &mut Progress<'a>,
    start: Start<'a>,
    stdin: &[u8],
    verifier: &dyn SecondVerifier,
) -> Result<(), FollowRefusal> {
    let entries = frame::read(stdin).map_err(FollowRefusal::Framing)?;
    let mut policies = entries.policy.as_slice();
    match start {
        Start::Baseline(baseline) => progress.held = baseline.map(Held::open).transpose()?,
        Start::Anchor(_) if entries.is_empty() => return Ok(()),
        Start::Anchor(anchor) => {
            anchor::take(progress, anchor, policies.first())?;
            // The entry that the anchor names is the baseline now, so the walk starts after it.
            policies = policies.get(1..).unwrap_or_default();
        }
    }
    if progress.held.is_none() {
        return if entries.is_empty() {
            Ok(())
        } else {
            Err(FollowRefusal::NoBaseline)
        };
    }
    chain::walk(progress, policies, verifier)?;
    // Under an unmatched recovery baseline, a move baseline included, nothing has shown that the chain holds it, so its
    // admin keys verify no run, and every grants entry is skipped. The walk runs first, so an entry that matched the
    // baseline lets them be read.
    if let Some(held) = progress
        .held
        .as_ref()
        .filter(|held| !held.origin.is_unmatched_recovery())
    {
        progress.bases = bases::read(held.stored.doc(), &entries.grants, verifier);
    }
    Ok(())
}
