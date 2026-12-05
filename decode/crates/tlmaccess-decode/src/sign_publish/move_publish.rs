//! `sign-move-publish` (signer.md, "`sign-move-publish`"): the pair of the publish that moves this device's signing from
//! an admin key that `tilism` holds, OLD, onto this device's key, which gives the helper its first baseline under the
//! owner's approval, tied to the head that the publish follows and signed by OLD. The steps, which run before any prompt,
//! are:
//!
//! 1. `batch` frames the pair, the chunk of the head and the chunk of the policy's signatures, and nothing after them.
//! 2. The key is the admin key, and the device holds no anchor and either no policy or an unmatched recovery baseline
//!    (`hold_replaceable`), as in `sign-recovery-publish`.
//! 3. `pair` holds the policy as `sign-recovery-publish` does before its signatures. The head is then a policy on its own,
//!    of the policy's tenant, at the version below it and named by its `previous` ([`MoveFault::HeadTenant`] to
//!    [`MoveFault::HeadNotPrevious`]), and it does not hold this device's key by identity. The policy is the head with
//!    only the move's change ([`moved`]), and both checks of sshsig.md must accept a signature of the policy by OLD alone.
//! 4. The decoder's own rules of a policy with nothing stored before it hold, which are its expiry and the enrolled
//!    tenant, and `describe` words the approval. The policy's seal key is taken as it is and never refused.
//!
//! The policy and the key list are then signed, and neither the chunk of the head nor the chunk of signatures gets a
//! line. The decoder stores nothing. The app refuses the call while another call that may take a first baseline is
//! open, checks again in 1 step with the store that it holds the same state as at the start, and stores the decoded head
//! as an unmatched move baseline.

use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;

use super::describe::describe_move;
use super::pair::{self, Checked, Recovered};
use super::recovery::no_verdict;
use super::{PublishFault, RecoveryCall, hold_replaceable, require_signers, run_framed, signed};
use crate::batch::{Move, SIGN_MOVE_PUBLISH, read_move};
use crate::canonical;
use crate::decoded::Decoded;
use crate::follow::SignatureFault;
use crate::head::{PolicyHead, Step};
use crate::policy::describe::{Approval, describe_against};
use crate::policy::{self, AdminKey, Doc, Policy, ReadKey};
use crate::refusal::{ChainFault, Refusal};
use crate::request::Context;
use crate::seal_key::SealKey;
use crate::signed_entry::Signed;

const CALL: RecoveryCall = RecoveryCall::Move;

/// The members that a move publish may change against its head, which [`moved`] cuts from both documents before it
/// compares the rest by its canonical bytes. `tenant` is held by [`MoveFault::HeadTenant`], and `version` and `previous`
/// by checks 2 and 3 of the head, and the 2 lists are compared as sets.
const MOVED_MEMBERS: [&str; 5] = ["admin_keys", "expires", "previous", "read_keys", "version"];

/// What a move publish breaks of its head, its change from the head or its signatures (signer.md, "`sign-move-publish`",
/// step 3). No text holds a byte of the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MoveFault {
    /// The chunk of the head is no policy that the reader accepts on its own, for the reason `fault`.
    Head(policy::Fault),
    /// The head is for another tenant than the move publish.
    HeadTenant,
    /// The head is at the version `head`, which is not the one below the move publish's.
    HeadNotBelow { head: u64 },
    /// The move publish's `previous` is not the hash of the head.
    HeadNotPrevious,
    /// An admin key of the head is this device's key by identity, so that its signature alone could publish the
    /// policy (signer.md, "Security considerations").
    HelperKeyInHead,
    /// The move publish is not the head with only this device's key added as an admin key and 1 read key moved to its
    /// label.
    NotHeadPlusMove,
    /// The chunk of signatures holds no signature that both checks accept by OLD, the admin key of the head whose read
    /// key the move hands to this device's key, for the reason `fault`.
    Signature(SignatureFault),
}

impl fmt::Display for MoveFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Head(fault) => write!(f, "the head that the request carries is refused as {fault}"),
            Self::HeadTenant => f.write_str(
                "the head that the request carries is for another tenant than the move publish",
            ),
            Self::HeadNotBelow { head } => write!(
                f,
                "the head that the request carries is at version {head}, which is not the version below the move publish's"
            ),
            Self::HeadNotPrevious => f.write_str(
                "the move publish's previous is not the hash of the head that the request carries",
            ),
            Self::HelperKeyInHead => f.write_str(
                "the head that the request carries already holds this key among its admin keys, so its signature alone could publish the policy",
            ),
            Self::NotHeadPlusMove => f.write_str(
                "the move publish is not its head with only this key added as an admin key and 1 read key moved to its label",
            ),
            Self::Signature(fault) => write!(
                f,
                "the chunk of signatures holds no signature that both checks accept by the admin key of the head whose read key the move hands to this key, {fault}"
            ),
        }
    }
}

impl From<MoveFault> for Refusal {
    fn from(fault: MoveFault) -> Self {
        Self::Publish(PublishFault::Move(fault))
    }
}

/// Decodes the request `stdin` of `sign-move-publish`.
///
/// # Errors
///
/// [`Refusal::Framing`] for a request that is not framed as a move publish, and [`Refusal::Batch`] for every other
/// refusal, with the words of `sign-move-publish` before the cause.
pub(crate) fn decode(context: &Context, stdin: &[u8]) -> Result<Decoded, Refusal> {
    run_framed(&SIGN_MOVE_PUBLISH, context, stdin, read_move, check)
}

fn check(context: &Context, request: &Move<'_>) -> Result<Decoded, Refusal> {
    let publish = &request.publish;
    require_signers(context, false)?;
    hold_replaceable(context, CALL)?;

    let Recovered {
        policy,
        head,
        key_list,
        helper,
    } = pair::check_recovery(context, publish, CALL)?;
    let followed = read_head(request.head)?;
    let followed = followed.doc();
    hold_tie(followed, request.head, policy.doc())?;
    // The 1 comparison of the call by identity, so that the FIDO twin of this device's key counts as it.
    if followed
        .admin_keys
        .iter()
        .any(|admin| admin.key.identity() == context.key.identity())
    {
        return Err(MoveFault::HelperKeyInHead.into());
    }
    let change = moved(
        followed,
        request.head,
        policy.doc(),
        publish.policy.message,
        &helper,
    )?;
    Signed {
        verifier: context.second_verifier().unwrap_or(&no_verdict),
        namespace: policy::NAMESPACE,
        message: publish.policy.message,
        signatures: &request.signatures,
    }
    .verified(std::slice::from_ref(&change.old.key), 1)
    .map_err(MoveFault::Signature)?;

    let described = describe_against(
        context,
        &policy,
        publish.policy.message,
        None,
        Approval::SetsBaseline,
    )?;
    let pair = Checked {
        policy,
        described,
        key_list,
    };
    let description = describe_move(context, &pair, followed, &helper, &change)?;
    Ok(signed(
        description,
        publish,
        (head, &pair.policy.doc().tenant),
        pair.described.agent_keys,
        Vec::new(),
    ))
}

/// The chunk of the head as a policy that the reader accepts on its own (policydoc.md, "Rules a document satisfies on its
/// own"). Nothing else of it is trusted, and it is read once.
fn read_head(head: &[u8]) -> Result<Policy, Refusal> {
    Policy::parse(policy::NAMESPACE, head)
        .map_err(|fault| Refusal::of_policy_fault(fault, |fault| MoveFault::Head(fault).into()))
}

/// Checks 1 to 3 of policydoc.md's "Following the head", with the request's head as the head: `policy` is for its
/// tenant, at the version after it, and names its bytes as `previous`. [`PolicyHead::follow`] is the 1 owner of checks
/// 2 and 3, and the texts are the move's own, because [`ChainFault`]'s name a stored policy, which this device does not
/// hold here.
fn hold_tie(head: &Doc, bytes: &[u8], policy: &Doc) -> Result<(), MoveFault> {
    if head.tenant != policy.tenant {
        return Err(MoveFault::HeadTenant);
    }
    match PolicyHead::of_signed(head.version, bytes)
        .follow(policy.version, policy.previous.as_deref())
    {
        Ok(Step::Next) => Ok(()),
        Err(Refusal::Chain(ChainFault::Previous)) => Err(MoveFault::HeadNotPrevious),
        // A version at or below the head's, or more than 1 above it.
        Ok(Step::Behind | Step::Level) | Err(_) => {
            Err(MoveFault::HeadNotBelow { head: head.version })
        }
    }
}

/// What a move publish changes of its head, besides the admin key that it adds.
pub(super) struct Moved<'h> {
    /// OLD, the admin key of the head whose device's read key moves.
    pub(super) old: &'h AdminKey,
    /// That read key, as the head has it.
    pub(super) read: &'h ReadKey,
}

/// The move, when `policy`, which was read from `policy_bytes`, is `head`, read from `head_bytes`, with only the move's
/// change (signer.md, "`sign-move-publish`", step 3): the 2 documents' canonical bytes are equal once [`MOVED_MEMBERS`]
/// are cut, the policy's admin keys are the head's and `added`, which is this device's, and its read keys are the head's
/// with 1 whose `device` becomes `added`'s label, keeping its key and `seal_key`. OLD is the admin key of the head whose
/// label that read key had. Each key is compared by every field that the document gives it, and each list as a set, so a
/// reordered list of keys passes and any other reordering does not.
///
/// The head holds no key by `added`'s identity (the caller's check), so `added` is the 1 admin key that the policy adds,
/// and the head's labels are unique and every read key's `device` is 1 of them, which `check_labels` makes so, so the
/// counts and the containment below leave the policy no other key.
///
/// # Errors
///
/// [`MoveFault::NotHeadPlusMove`].
fn moved<'h>(
    head: &'h Doc,
    head_bytes: &[u8],
    policy: &Doc,
    policy_bytes: &[u8],
    added: &AdminKey,
) -> Result<Moved<'h>, MoveFault> {
    let admins: HashSet<_> = head.admin_keys.iter().map(admin_entry).collect();
    let admins_added = policy.admin_keys.len() == head.admin_keys.len() + 1
        && policy
            .admin_keys
            .iter()
            .filter(|admin| admin.key.wire() != added.key.wire())
            .all(|admin| admins.contains(&admin_entry(admin)));
    let kept: HashSet<_> = policy.read_keys.iter().map(read_entry).collect();
    let mut moving = head
        .read_keys
        .iter()
        .filter(|read| !kept.contains(&read_entry(read)));
    let (Some(read), None) = (moving.next(), moving.next()) else {
        return Err(MoveFault::NotHeadPlusMove);
    };
    let read_moved = policy.read_keys.len() == head.read_keys.len()
        && kept.contains(&ReadEntry {
            device: &added.label,
            ..read_entry(read)
        });
    let old = head
        .admin_keys
        .iter()
        .find(|admin| admin.label == read.device);
    match old {
        // The bytes are compared last, because the cut copies them.
        Some(old) if admins_added && read_moved && same_rest(head_bytes, policy_bytes) => {
            Ok(Moved { old, read })
        }
        _ => Err(MoveFault::NotHeadPlusMove),
    }
}

/// Whether the 2 documents, which the reader accepted, have the same canonical bytes without [`MOVED_MEMBERS`]. A
/// document that the cut cannot read is never the same.
fn same_rest(head: &[u8], policy: &[u8]) -> bool {
    cut(head).is_some_and(|head| cut(policy).is_some_and(|policy| head == policy))
}

/// `doc`, which the reader accepted, without [`MOVED_MEMBERS`], or `None` when the cut cannot read it.
fn cut(doc: &[u8]) -> Option<Cow<'_, [u8]>> {
    MOVED_MEMBERS
        .iter()
        .try_fold(Cow::Borrowed(doc), |doc, name| {
            // A member that the document lacks, such as the `previous` of a version 1, leaves it as it is, with no copy.
            let cut = match canonical::without_member(&doc, name)? {
                Cow::Owned(cut) => Some(cut),
                Cow::Borrowed(_) => None,
            };
            Some(cut.map_or(doc, Cow::Owned))
        })
}

/// An admin key by every field of it: its key line, comment included, its label and its kind.
#[derive(PartialEq, Eq, Hash)]
struct AdminEntry<'a> {
    wire: &'a [u8],
    comment: Option<&'a str>,
    label: &'a str,
    kind: &'a str,
}

fn admin_entry(admin: &AdminKey) -> AdminEntry<'_> {
    AdminEntry {
        wire: admin.key.wire(),
        comment: admin.key.comment(),
        label: &admin.label,
        kind: &admin.kind,
    }
}

/// A read key by every field of it: its key line, comment included, its device and its seal key's point.
#[derive(PartialEq, Eq, Hash)]
struct ReadEntry<'a> {
    wire: &'a [u8],
    comment: Option<&'a str>,
    device: &'a str,
    seal: Option<&'a [u8]>,
}

fn read_entry(read: &ReadKey) -> ReadEntry<'_> {
    ReadEntry {
        wire: read.key.wire(),
        comment: read.key.comment(),
        device: &read.device,
        seal: read.seal_key.as_ref().map(SealKey::point),
    }
}
