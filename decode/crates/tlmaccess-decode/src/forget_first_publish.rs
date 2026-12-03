//! `forget-first-publish <hash>` (signer.md, "`forget-first-publish`"): the owner's way back after the coordinator refused
//! the first publish, because a helper never signs a second version 1, and after a recovery or move publish that never
//! landed or that `follow` matched to bytes that the chain does not hold.
//!
//! The decoder only checks the baseline and words the approval. It signs nothing, so the answer holds no document to sign,
//! and clearing the baseline when the owner says yes is the app's, as is the check, in 1 step with the clear, that the
//! baseline is still the one and of the kind that the approval named.

use std::fmt;

use crate::decoded::Decoded;
use crate::description::{Description, Detail};
use crate::follow::Origin;
use crate::head::PolicyHead;
use crate::headline::{Line, Name};
use crate::names::hash_text;
use crate::refusal::Refusal;
use crate::request::Context;
use crate::show::number;
use crate::sign_publish::open_baseline;
use crate::text::{Text, escape};

/// The words that start the helper's stderr when it refuses before any prompt.
const REFUSAL: &str = "refusing to forget the first policy";

/// Why a baseline is not one that `forget-first-publish` clears.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForgetFault {
    /// The baseline is a policy at a later version than 1 that neither `sign-recovery-publish` nor `sign-move-publish`
    /// stored, which is never forgotten, so that the baseline stays a guard against signing a fork.
    NotFirst { version: u64 },
    /// The hash is not the hash of the baseline.
    OtherHash,
    /// A `follow` has seen the coordinator publish the baseline, a version 1, so a second version 1 would fork the
    /// account.
    Published,
    /// The context does not say how this machine came to hold the baseline, so it may be one that `follow` took from an
    /// anchor, whose forgetting would let `sign-first-publish` take a version 1 that `tilism` chose.
    NoOrigin,
    /// The baseline is a version 1 that this machine signed with a baseline before it, which neither
    /// `sign-first-publish` nor a plain `sign --message-stdin` with nothing stored ever stores, so its tenant is held
    /// (signer.md, "Notation") and forgetting it would let a second first publish of an account whose chain may hold
    /// this device's key through.
    NotFirstPublish,
}

impl fmt::Display for ForgetFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFirst { version } => write!(
                f,
                "the policy that this machine holds is version {version}, and only version 1 is forgotten"
            ),
            Self::OtherHash => {
                f.write_str("the hash is not the hash of the policy that this machine holds")
            }
            Self::Published => f.write_str(
                "the coordinator has published the policy that this machine holds, and a published version 1 is never forgotten",
            ),
            Self::NoOrigin => f.write_str(
                "this machine does not say how it came to hold its policy, and only a version 1 that it signed with nothing stored before it is forgotten",
            ),
            Self::NotFirstPublish => f.write_str(
                "this machine signed the policy that it holds with a policy stored before it, and only a version 1 that it signed with nothing stored before it is forgotten",
            ),
        }
    }
}

/// The words of a recovery baseline's approval, which name the call that stored it (signer.md, step 2).
struct RecoveryWords {
    reason: &'static str,
    kind: &'static str,
    /// What the headline calls the baseline, after "Forget".
    named: &'static str,
    /// Where the account's policy comes from once it is forgotten, while it is unmatched.
    from_unmatched: &'static str,
    /// The same, once a `follow` matched it.
    from_matched: &'static str,
}

/// A baseline that `sign-recovery-publish` stored.
const RECOVERY: RecoveryWords = RecoveryWords {
    reason: "forget the recovery policy you signed",
    kind: "Forget recovery policy",
    named: "the recovery policy you signed",
    from_unmatched: "a new recovery or a device invite",
    from_matched: "a new recovery or a device invite",
};

/// A baseline that `sign-move-publish` stored. Once a `follow` matched it the chain may hold the move publish, which
/// holds this helper's key, and a move refuses a head that holds it, so the matched text offers no new move.
const MOVE: RecoveryWords = RecoveryWords {
    reason: "forget the policy that moved your key here",
    kind: "Forget move policy",
    named: "the policy that moved your key here",
    from_unmatched: "a new move, a recovery or a device invite",
    from_matched: "a recovery or a device invite",
};

/// The 2 kinds of baseline that signer.md's step 1 tells apart, read once from the context's origin.
enum Kind {
    /// A recovery baseline, a move baseline included, which is forgotten at any version, whether a `follow` has matched
    /// it, and the words that name the call that stored it.
    Recovery {
        matched: bool,
        words: &'static RecoveryWords,
    },
    /// Any other baseline, which is forgotten only at version 1, and whether its origin lets it be: only a version 1
    /// that the helper signed with no baseline or anchor stored, by `sign-first-publish` or by a plain
    /// `sign --message-stdin` ([`Origin::is_own_first_publish`]), which no `follow` has matched since (signer.md,
    /// "`forget-first-publish`", step 1). A version that `follow` took, from the coordinator or from an anchor, and one
    /// that a `follow` matched, are published, and with no origin nothing says which it is. A version that this Mac
    /// signed with a baseline before it is none of those, and its tenant is held. The fault is refused only after the
    /// version and the hash, in the order that [`decode`] gives.
    First(Result<(), ForgetFault>),
}

impl Kind {
    fn of(origin: Option<&Origin>) -> Self {
        match origin {
            Some(&Origin::Recovery { matched }) => Self::Recovery {
                matched,
                words: &RECOVERY,
            },
            Some(&Origin::Move { matched }) => Self::Recovery {
                matched,
                words: &MOVE,
            },
            Some(origin @ Origin::Signed { matched: false, .. }) => {
                Self::First(if origin.is_own_first_publish() {
                    Ok(())
                } else {
                    Err(ForgetFault::NotFirstPublish)
                })
            }
            Some(Origin::Followed | Origin::Signed { matched: true, .. }) => {
                Self::First(Err(ForgetFault::Published))
            }
            None => Self::First(Err(ForgetFault::NoOrigin)),
        }
    }
}

/// Decodes `forget-first-publish` for `hash`, as the caller was given it. It opens the baseline as `sign-publish` does,
/// with the same checks of the key, and then refuses before any prompt unless `hash` is the baseline's hash (written as a
/// document writes a `previous`) and the baseline is 1 of the 2 that may be forgotten (signer.md, step 1):
///
/// - a recovery baseline, a move baseline included, matched or not, by the context's origin, at any version, whose
///   approval names the call that stored it and says whether a `follow` has matched it;
/// - otherwise a version 1 that the context's origin says the helper signed with nothing stored before it, by
///   `sign-first-publish` or by a plain `sign --message-stdin`, which is `Signed` with no baseline before it, and no
///   `follow` has seen published, which is checked for its version first, then its hash, then its origin.
///
/// It describes the approval of the baseline's kind with the spec's sentence (step 2), and signs nothing.
///
/// # Errors
///
/// [`Refusal::Batch`] with the words `refusing to forget the first policy` and the refusal of the baseline's checks
/// (see [`open_baseline`]) or a [`ForgetFault`].
pub(crate) fn decode(context: &Context, hash: &str) -> Result<Decoded, Refusal> {
    let refuse = |cause| Refusal::Batch {
        answer: REFUSAL,
        cause: Box::new(cause),
    };
    let forget = |fault| refuse(Refusal::Forget(fault));
    let baseline = open_baseline(context).map_err(refuse)?;
    let head = baseline.head();
    let stored = hash_text(head.hash());
    let hold_hash = || {
        if hash == stored {
            Ok(())
        } else {
            Err(forget(ForgetFault::OtherHash))
        }
    };
    let description = match Kind::of(context.baseline_origin()) {
        Kind::Recovery { matched, words } => {
            hold_hash()?;
            let (seen, from) = if matched {
                (
                    "This device was told that the coordinator accepted it",
                    words.from_matched,
                )
            } else {
                (
                    "This device has not seen the coordinator accept it",
                    words.from_unmatched,
                )
            };
            approval(
                [words.reason, words.kind],
                head,
                &stored,
                Line::join([
                    Line::fixed("Forget "),
                    Line::fixed(words.named),
                    Line::fixed(" (version "),
                    Line::number(head.version()),
                    Line::fixed(", "),
                    Line::name(&Name::hash(&stored)?),
                    Line::fixed(")? "),
                    Line::fixed(seen),
                    Line::fixed(", and it will take the account's policy from "),
                    Line::fixed(from),
                ]),
            )
        }
        Kind::First(forgettable) => {
            if head.version() != 1 {
                return Err(forget(ForgetFault::NotFirst {
                    version: head.version(),
                }));
            }
            hold_hash()?;
            forgettable.map_err(forget)?;
            approval(
                ["forget the first policy you signed", "Forget first policy"],
                head,
                &stored,
                Line::join([
                    Line::fixed("Forget the first policy you signed (version 1, "),
                    Line::name(&Name::hash(&stored)?),
                    Line::fixed(")? The coordinator refused it, and you will sign a new one"),
                ]),
            )
        }
    }?;
    Ok(Decoded::batch(description, Vec::new()))
}

/// The approval of a forget, with its reason and kind, the headline that names the baseline, which is the text of
/// signer.md's step 2 and holds the 1 hash that a headline may hold ("Approval headlines"), and the baseline's version
/// and hash as its details.
fn approval(
    [reason, kind]: [&'static str; 2],
    head: &PolicyHead,
    stored: &str,
    headline: Line,
) -> Result<Description, Refusal> {
    Description::new(
        Text::fixed(reason),
        Text::fixed(kind),
        vec![headline],
        None,
        vec![
            Detail::labelled("version", number(head.version())),
            Detail::labelled("policy hash", escape(stored)),
        ],
    )
}
