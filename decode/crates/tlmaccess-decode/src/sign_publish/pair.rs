//! The pair of `sign-publish` (signer.md, "The checks"): the policy that is the next version after the baseline and whose
//! change the helper's 1 signature meets, and the key list that is its own. The pair of `sign-first-publish` is version 1
//! and the key list that is its own. The pair of `sign-recovery-publish` is at version 2 or later, at a threshold of 1,
//! lists this device's key, and has the key list that is its own.

use crate::batch::{Pair, Publish};
use crate::head::{PolicyHead, Step};
use crate::key_line::KeyLine;
use crate::policy::describe::{Approval, Described, FIRST_VERSION, describe_against};
use crate::policy::{AdminKey, Doc, Policy, Stored};
use crate::refusal::{ChainFault, OwnKeyFault, Refusal, TiedPolicy};
use crate::request::{Context, SealRule};
use crate::seal_key::SealKey;
use crate::sign_publish::{PublishFault, RecoveryCall};
use crate::text::Quoted;
use crate::{keylist, own_admin_key};

/// A policy and key list that passed, with the policy described against the baseline.
pub(crate) struct Checked {
    pub(crate) policy: Policy,
    pub(crate) described: Described,
    pub(crate) key_list: keylist::KeyList,
}

/// Checks the pair of `request` against `baseline`: the policy is a policy that the reader accepts, is the next version
/// after the baseline, names it as its `previous`, is for its tenant and has not expired, and the 1 signature of the
/// context's key meets all 3 counts of check 5 with the baseline as the head. When the helper answers `seal-pub`, the
/// policy gives this device's own read key the baseline's `seal_key` or the answer. The key list is the list that the
/// policy gives.
///
/// # Errors
///
/// [`PublishFault::NotNext`] for a policy more than 1 version after the baseline and [`PublishFault::NotNewer`] for one at
/// the baseline's version or below, which both name the baseline's, and [`Refusal::Chain`] for a policy that does not
/// follow the baseline in another way. [`PublishFault::NeedsQuorum`], [`PublishFault::NeedsRecovery`]
/// or [`PublishFault::NeedsOwnKeys`] for a change whose counts that 1 signature does not meet,
/// [`PublishFault::SealKeyNotKept`] for a seal key that is neither, and the refusal of the reader of each document for a
/// document that it does not accept.
pub(crate) fn check(
    context: &Context,
    baseline: &Stored<'_>,
    request: &Publish<'_>,
) -> Result<Checked, Refusal> {
    let policy = read_policy(&request.policy)?;
    let held = baseline.head().version();
    let described = match describe_against(
        context,
        &policy,
        request.policy.message,
        Some(baseline),
        Approval::Signs,
    ) {
        // A version more than 1 ahead is a gap that this machine has not followed.
        Err(Refusal::Chain(ChainFault::Gap)) => {
            return Err(Refusal::Publish(PublishFault::NotNext { baseline: held }));
        }
        other => other?,
    };
    if described.step != Some(Step::Next) {
        return Err(Refusal::Publish(PublishFault::NotNewer { baseline: held }));
    }
    if let Some(need) = described.need {
        need.met_by(baseline.doc(), policy.doc(), &[&context.key])
            .map_err(|shortfall| Refusal::Publish(PublishFault::from(shortfall)))?;
    }
    hold_seal_key(context, Some(baseline), policy.doc())?;

    let key_list = read_key_list(&request.key_list, &policy, described.head.hash())?;
    Ok(Checked {
        policy,
        described,
        key_list,
    })
}

/// Checks the pair of `request` as a tenant's first: the policy is version 1, which the reader accepts only with nothing
/// before it, lists this call's key, is for the enrolled tenant and has not expired, and the key list is the list that the
/// policy gives, so it names exactly the policy's admin keys and read keys. No signature count is held, because a first
/// document has no head to take it from. A context with no enrolled tenant holds the policy to none, because signer.md
/// does not require a Mac to be enrolled before a first publish. When the helper answers `seal-pub`, the policy gives
/// this device's own read key the answer as its `seal_key` (signer.md, "`sign-first-publish`", step 3). A policy of a
/// held tenant is refused before its keys are read (signer.md, step 2), because the chain of that tenant may hold this
/// device's key, and a first baseline would let the host key documents of this request count there.
///
/// # Errors
///
/// [`PublishFault::NotFirst`] for a policy at another version, [`PublishFault::HeldTenant`] for one of a held tenant,
/// [`PublishFault::HelperKeyRecovery`] for one that lists the call's key as a recovery key, [`Refusal::OwnKeyNotAdmin`]
/// for one that does not list the call's key, [`Refusal::Chain`] for one for another tenant than the enrolled one or
/// one that has expired, [`PublishFault::SealKeyNotAnswered`] for one whose own seal key is not the answer, and the
/// refusal of the reader of each document for a document that it does not accept.
pub(super) fn check_first(context: &Context, request: &Publish<'_>) -> Result<Checked, Refusal> {
    let policy = read_policy(&request.policy)?;
    let version = policy.doc().version;
    if version != FIRST_VERSION {
        return Err(Refusal::Publish(PublishFault::NotFirst { version }));
    }
    context.refuse_held_tenant(&policy.doc().tenant)?;
    hold_not_recovery_key(context, policy.doc())?;
    let described = describe_against(
        context,
        &policy,
        request.policy.message,
        None,
        Approval::SetsBaseline,
    )?;
    hold_seal_key(context, None, policy.doc())?;
    let key_list = read_key_list(&request.key_list, &policy, described.head.hash())?;
    Ok(Checked {
        policy,
        described,
        key_list,
    })
}

/// The documents of a pair that gives this device its first baseline by `call`, before any signature over it is read.
pub(super) struct Recovered {
    pub(super) policy: Policy,
    /// The head that the policy's bytes give, which the key list names.
    pub(super) head: PolicyHead,
    pub(super) key_list: keylist::KeyList,
    /// The policy's admin key that this call's key is by its encoding, whose label the approval names.
    pub(super) helper: AdminKey,
}

/// Checks the pair of `request` as the documents of `call` (signer.md, "`sign-recovery-publish`", step 3): the policy is
/// a policy that the reader accepts, at version 2 or later, with an `admin_threshold` of 1, that lists this call's key
/// among its admin keys by its encoding and not as a recovery key, and the key list is the list that the policy gives.
/// Nothing is described here and no rule of a stored policy is read, because the policy follows nothing that this device
/// holds. The caller holds the policy's signatures, its seal key and the decoder's own rules of a policy with nothing
/// stored after this.
///
/// The recovery-key check runs before the check by encoding and the key list, where signer.md's step 3 lists it after
/// them, so that a policy that lists this device's key as a recovery key is refused with a reason that names its label.
/// The order changes no verdict, because a policy that fails any of the 3 checks is refused.
///
/// # Errors
///
/// [`PublishFault::RecoveryVersion1`], [`PublishFault::RecoveryThreshold`], [`PublishFault::HelperKeyRecovery`],
/// [`Refusal::OwnKeyNotAdmin`] with [`OwnKeyFault::Recovery`], and the refusal of the reader of each document for a
/// document that it does not accept.
pub(super) fn check_recovery(
    context: &Context,
    request: &Publish<'_>,
    call: RecoveryCall,
) -> Result<Recovered, Refusal> {
    let policy = read_policy(&request.policy)?;
    let doc = policy.doc();
    if doc.version <= FIRST_VERSION {
        return Err(Refusal::Publish(PublishFault::RecoveryVersion1 { call }));
    }
    if doc.admin_threshold != 1 {
        return Err(Refusal::Publish(PublishFault::RecoveryThreshold {
            call,
            threshold: doc.admin_threshold,
        }));
    }
    hold_not_recovery_key(context, doc)?;
    let helper = own_admin_key::admin_key_of(doc, context, OwnKeyFault::Recovery(call))?.clone();
    let head = PolicyHead::of_signed(doc.version, request.policy.message);
    let key_list = read_key_list(&request.key_list, &policy, head.hash())?;
    Ok(Recovered {
        policy,
        head,
        key_list,
        helper,
    })
}

/// Refuses a policy that would give this device its first baseline with this device's key among its recovery keys,
/// compared by identity, so that its FIDO twin counts too (signer.md, "`sign-first-publish`", step 2). A recovery key is
/// the owner's offline key, and a device key listed as one would let this device alone meet a recovery count. A policy
/// holds a key in at most 1 role, so at most 1 admin key has this identity.
///
/// # Errors
///
/// [`PublishFault::HelperKeyRecovery`], which names that admin key's label.
fn hold_not_recovery_key(context: &Context, doc: &Doc) -> Result<(), Refusal> {
    let own = context.key.identity();
    match doc
        .admin_keys
        .iter()
        .find(|admin| admin.is_recovery() && admin.key.identity() == own)
    {
        Some(admin) => Err(Refusal::Publish(PublishFault::HelperKeyRecovery {
            label: Quoted::new(&admin.label),
        })),
        None => Ok(()),
    }
}

/// Holds the `seal_key` that `policy` gives this device's own read key to the context's `seal-pub` answer (signer.md,
/// "`seal-pub` and `open-seal`"): the pair of `sign-publish` keeps the baseline's or takes the answer, and a first or
/// recovery publish, which has no `baseline`, takes the answer. Each document's own read key is found by its own label of
/// the context's key, because a policy may relabel that key.
///
/// # Errors
///
/// [`PublishFault::SealKeyNotKept`], which names the baseline's version, and [`PublishFault::SealKeyNotAnswered`] with no
/// baseline.
pub(super) fn hold_seal_key(
    context: &Context,
    baseline: Option<&Stored<'_>>,
    policy: &Doc,
) -> Result<(), Refusal> {
    let (rule, fault) = match baseline {
        Some(baseline) => (
            SealRule::AnswerOrKept(own_seal_key(baseline.doc(), &context.key)),
            PublishFault::SealKeyNotKept {
                baseline: baseline.head().version(),
            },
        ),
        None => (SealRule::Answer, PublishFault::SealKeyNotAnswered),
    };
    if context.holds_own_seal_key(own_seal_key(policy, &context.key), rule) {
        Ok(())
    } else {
        Err(Refusal::Publish(fault))
    }
}

/// The `seal_key` of this device's own read key in `doc`: the read key whose `device` is `doc`'s label of the admin key
/// `key`, which `check_labels` makes the only one. It is `None` when `doc` has no such read key or the key has none.
pub(super) fn own_seal_key<'a>(doc: &'a Doc, key: &KeyLine) -> Option<&'a SealKey> {
    let label = &doc.admin_key(key)?.label;
    doc.read_keys
        .iter()
        .find(|read| &read.device == label)?
        .seal_key
        .as_ref()
}

/// Reads the policy pair's message, which is not yet held to any baseline.
fn read_policy(pair: &Pair<'_>) -> Result<Policy, Refusal> {
    Ok(Policy::parse(pair.namespace, pair.message)?)
}

/// Reads the key list pair, which must be the list of `policy`, whose hash is `policy_hash`.
fn read_key_list(
    pair: &Pair<'_>,
    policy: &Policy,
    policy_hash: &[u8; 32],
) -> Result<keylist::KeyList, Refusal> {
    let key_list = keylist::read(pair)?;
    keylist::tie(policy.doc(), policy_hash, pair.message, TiedPolicy::Request)?;
    Ok(key_list)
}
