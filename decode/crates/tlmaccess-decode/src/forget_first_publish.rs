//! `forget-first-publish <hash>` (signer.md, "`forget-first-publish`"): the owner's way back after the coordinator refused
//! the first publish, because a helper never signs a second version 1.
//!
//! The decoder only checks the baseline and words the approval. It signs nothing, so the answer holds no document to sign,
//! and clearing the baseline when the owner says yes is the app's.

use std::fmt;

use crate::decoded::Decoded;
use crate::description::{Description, Detail};
use crate::follow::Origin;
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
    /// The baseline is a policy at a later version than 1, which is never forgotten, so that the baseline stays a guard
    /// against signing a fork.
    NotFirst { version: u64 },
    /// The hash is not the hash of the baseline.
    OtherHash,
    /// A `follow` has seen the coordinator publish the baseline, so a second version 1 would fork the account.
    Published,
    /// The context does not say how this machine came to hold the baseline, so it may be one that `follow` took from an
    /// anchor, whose forgetting would let `sign-first-publish` take a version 1 that `tilism` chose.
    NoOrigin,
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
                "this machine does not say how it came to hold its policy, and only a version 1 that it signed in sign-first-publish is forgotten",
            ),
        }
    }
}

/// Whether `origin` lets the baseline be forgotten: only a version that this Mac signed, which no `follow` has matched
/// since (signer.md, "`forget-first-publish`", step 1). A version that `follow` took, from the coordinator or from an
/// anchor, and one that a `follow` matched, are published, and with no origin nothing says which it is.
fn forgettable(origin: Option<&Origin>) -> Result<(), ForgetFault> {
    match origin {
        Some(Origin::Signed { matched: false, .. }) => Ok(()),
        Some(Origin::Followed | Origin::Signed { matched: true, .. }) => {
            Err(ForgetFault::Published)
        }
        None => Err(ForgetFault::NoOrigin),
    }
}

/// Decodes `forget-first-publish` for `hash`, as the caller was given it. It opens the baseline as `sign-publish` does,
/// with the same checks of the key, and then refuses before any prompt unless the baseline is version 1, `hash` is its
/// hash (written as a document writes a `previous`), and the context's origin says that this Mac signed it and no
/// `follow` has seen it published. It describes the approval with the spec's sentence, and signs nothing.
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
    if head.version() != 1 {
        return Err(forget(ForgetFault::NotFirst {
            version: head.version(),
        }));
    }
    let stored = hash_text(head.hash());
    if hash != stored {
        return Err(forget(ForgetFault::OtherHash));
    }
    forgettable(context.baseline_origin()).map_err(forget)?;
    let description = Description::new(
        Text::fixed("forget the first policy you signed"),
        Text::fixed("Forget first policy"),
        Text::join([
            Text::fixed("Forget the first policy you signed (version 1, "),
            escape(&stored),
            Text::fixed(")? The coordinator refused it, and you will sign a new one"),
        ]),
        None,
        vec![
            Detail::labelled("version", number(head.version())),
            Detail::labelled("policy hash", escape(&stored)),
        ],
    )?;
    Ok(Decoded::batch(description, Vec::new()))
}
