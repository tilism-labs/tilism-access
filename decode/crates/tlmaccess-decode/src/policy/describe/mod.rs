//! The describer of a policy document: what the owner reads before the admin key signs it.
//!
//! The owner approves a policy by what it changes against the one this machine signed last, so a policy is described
//! as a change and never alone when a stored policy is there. It is described in full only when none is stored, which is
//! how a machine begins. The steps, in order:
//!
//! 1. The message is read with [`Policy::parse`], so that every rule of policydoc.md that needs nothing else holds.
//! 2. The stored policy, if there is one, is held to what its head says (`Stored`): its document hashes to its hash, is a
//!    policy and is at its version. One that is not is refused, because a baseline that cannot be trusted would describe
//!    the wrong change, and a description in full would hide that.
//! 3. The document must follow the stored one (`follow`): the same tenant, a version that is not more than 1 ahead of the
//!    stored one, a `previous` that is the stored hash when it is the next version, and an expiry after the helper's
//!    clock. A version further ahead is refused, because the verifier checks it against a head that this machine never
//!    saw, so what it changes and what it needs cannot be known here.
//! 4. What the change needs of the stored policy's admin keys is worked out (`need`), and the two documents are
//!    compared (`report`), with every kind of change in the order of its strength.
//!
//! No-downgrade is the app's rule: it refuses a policy at a lower version, or another document at the stored version,
//! from the head that this describer gives back (see [`crate::Decoded::policy_head`]). The describer shows such a policy
//! as what it is and refuses none of them for it.
//!
//! A document with no stored policy is described in full whatever its version, unless the context holds the tenant ID that
//! this device is enrolled in and the document is for another tenant, which is refused before any prompt. Only version 1
//! is held to the rule of a first document, and a later version is said to be set by a version that this device has not
//! seen.

mod access;
mod agents;
mod delegations;
mod explain;
mod follow;
mod grants;
mod headlines;
mod hosts;
mod keys;
pub(crate) mod need;
mod owner;
mod report;
mod roles;
mod services;

pub(crate) use self::explain::FIRST_VERSION;
use self::explain::{Against, Facts, Told, changes, told};
use self::follow::follow;
pub(crate) use self::headlines::{headlines, owner_devices};
pub(crate) use self::keys::{confirmed as confirmed_keys, listed_apart};
use self::need::{Need, need};
use self::report::Report;
use crate::decoded::{AgentKey, Decoded};
use crate::description::{Description, Detail};
use crate::document::decoded;
use crate::head::{PolicyHead, Step};
use crate::headline::Headline;
use crate::names::hash_text;
use crate::policy::{Doc, NAMESPACE, Policy, Stored};
use crate::refusal::Refusal;
use crate::request::Context;
use crate::show::{TenantHold, number};
use crate::sshsig::Request;
use crate::text::Text;

/// What a policy changed against the version before it, as the owner reads it: the change sentence and the rows of
/// the details view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Changed {
    pub(crate) sentence: Text,
    pub(crate) details: Vec<Detail>,
}

/// What `new` changed against `old`, the version before it. It is the comparison that [`describe`] makes against a
/// stored policy, so a version that `follow` crossed is shown as a policy about to be signed is.
pub(crate) fn changed(old: &Doc, new: &Doc) -> Changed {
    let (report, _) = Report::between(Some(old), new);
    let was = Text::join([Text::fixed("version "), number(old.version)]);
    Changed {
        sentence: changes(&report, &was),
        details: report.details().collect(),
    }
}

/// Describes the policy document of `request`, the message of a plain `sign`, against the stored policy of `context`
/// when it has one.
///
/// # Errors
///
/// [`Refusal::PolicyOutsideBatch`] for any message when the helper answers `seal-pub` ([`Context::with_seal_pub`]),
/// [`Refusal::Policy`] for a message that is not a policy document that the reader accepts,
/// [`PublishFault::HeldTenant`](crate::PublishFault::HeldTenant) for a version 1 of a held tenant (signer.md, "`sign
/// --message-stdin`"), [`Refusal::StoredPolicy`] for a stored policy that is not what its head says, and
/// [`Refusal::Chain`] for a document that does not follow the stored policy or that has expired.
pub(crate) fn describe(context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    if context.seal_pub().is_some() {
        return Err(Refusal::PolicyOutsideBatch);
    }
    let next = Policy::parse(request.namespace, request.message)?;
    if next.doc().version == FIRST_VERSION {
        context.refuse_held_tenant(&next.doc().tenant)?;
    }
    let stored = context.policy.as_ref().map(Stored::open).transpose()?;
    let described = describe_against(
        context,
        &next,
        request.message,
        stored.as_ref(),
        Approval::Signs,
    )?;
    Ok(decoded(NAMESPACE, request, described.description()?)
        .with_policy_head(described.head, &next.doc().tenant)
        .with_agent_keys(described.agent_keys))
}

/// A policy document that was described against the stored policy, with what a caller that composes a larger
/// description needs of the comparison.
pub(crate) struct Described {
    /// The change sentence of the comparison, which the description holds in its details, and which the publish
    /// batches read as the policy's change.
    pub(crate) sentence: Option<Text>,
    /// The values that the owner compares, such as a moved console's 2 origins, which the description holds open and
    /// the publish batches hold open too.
    pub(crate) open: Option<Text>,
    /// The rows of the document and its comparison, without the rows that the description adds before them, which the
    /// publish batches read as the policy's details.
    pub(crate) rows: Vec<Detail>,
    /// Where the document stands against the stored policy, which only its own description shows.
    applies: Text,
    /// The headlines of the document's change, before they are ordered, which a publish batch orders with those of its
    /// other documents.
    pub(crate) headlines: Vec<Headline>,
    /// The head that the app stores once the document is signed.
    pub(crate) head: PolicyHead,
    /// The agent keys that the document adds or replaces against the stored policy, or all of them when none is stored.
    pub(crate) agent_keys: Vec<AgentKey>,
    /// Where the document stands against the stored policy, or `None` when none is stored.
    pub(crate) step: Option<Step>,
    /// What the change needs of the stored policy's admin keys, or `None` when none is stored.
    pub(crate) need: Option<Need>,
}

impl Described {
    /// The description of the policy alone ([`explain::description`]).
    ///
    /// # Errors
    ///
    /// [`Refusal::Description`] when a text breaks the rules of a description, which is a bug of this describer.
    pub(crate) fn description(&self) -> Result<Description, Refusal> {
        explain::description(self)
    }
}

/// The approval that shows a policy, as far as its tenant goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Approval {
    /// A plain `sign`, a `sign-publish` or a recovery publish, which opens the tenant only when nothing held it. A
    /// recovery publish names the tenant in its own check and shows none of the policy's open values.
    Signs,
    /// A first publish or a move publish, which opens the tenant whatever held it ([`TenantHold::Baseline`]).
    SetsBaseline,
}

/// Describes `next`, which was read from `message`, against `stored`, by the steps above from step 3 on, for the
/// `approval` that shows it. [`describe`] is this for the policy of the request and the stored policy of the context,
/// and a request that signs a policy beside other documents calls it for the same policy.
///
/// # Errors
///
/// [`Refusal::Chain`] for a document that does not follow the stored policy or that has expired, and
/// [`Refusal::OwnKeyNotAdmin`] for a first document that does not list the context's key.
pub(crate) fn describe_against(
    context: &Context,
    next: &Policy,
    message: &[u8],
    stored: Option<&Stored<'_>>,
    approval: Approval,
) -> Result<Described, Refusal> {
    let doc = next.doc();
    let followed = follow(stored, doc, context)?;
    let step = followed.step;
    let tenant = match approval {
        Approval::Signs => followed.tenant,
        Approval::SetsBaseline => TenantHold::Baseline,
    };

    let (report, agent_keys) = Report::between(stored.map(Stored::doc), doc);
    let against = stored.zip(step).map(|(stored, standing)| Against {
        version: stored.doc().version,
        standing,
        need: need(stored.doc(), doc),
    });
    let need = against.as_ref().map(|against| against.need);
    let signed = PolicyHead::of_signed(doc.version, message);
    let stored = stored.map(Stored::doc);
    let lines = headlines(stored, doc)?;
    let Told {
        sentence,
        open,
        rows,
        applies,
    } = told(&Facts {
        doc,
        hash: hash_text(signed.hash()),
        stored,
        tenant,
        against,
        report: &report,
    });
    Ok(Described {
        sentence,
        open,
        rows,
        applies,
        headlines: lines,
        head: signed,
        agent_keys,
        step,
        need,
    })
}
