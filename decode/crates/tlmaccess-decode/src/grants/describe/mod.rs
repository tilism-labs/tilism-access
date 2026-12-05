//! The describer of a grants document: what the owner reads before the admin key signs it.
//!
//! A grants document is what a host takes as its quorum, its revocation keys, its CA and its emergency keys, and the
//! owner approved those when the policy was signed, so the document is tied to that policy before anything is shown. The
//! steps, in order:
//!
//! 1. The message is read with `Grants::read`, so that every rule of bundle.md that needs nothing else holds.
//! 2. The stored policy is opened as for a policy document (`Stored`), and the document is tied to it (`tie`): its tenant
//!    is the policy's, its server is a server of the policy, and what the compile copies from the policy is the
//!    policy's, which is its 10 fields, its root and break-glass accounts, and its delegations, roles and agents
//!    (signer.md, "The bundle tie"). With no stored policy nothing can tie it, so it is refused.
//! 3. The document's expiry must be after the helper's clock.
//! 4. The app is asked for the grants document that it holds for the document's server (see [`crate::BundleStore`]),
//!    and that document is held to what its head says (`stored`). One that is not is refused, because bytes that are not
//!    what the app says they are would describe the wrong change, and a store that fails is refused too, because a
//!    description in full would hide the change that a base would show.
//! 5. The stored document is the document's base when the document follows it, or replaces it as a delegated document,
//!    and then the document is described against it. `Stored::against` decides that, and the rest of the describer
//!    uses the base that it gives. Otherwise the document is described in full and never against an older
//!    document: a host applies a document only over its base, so a description against any other could say that
//!    nothing differs from a document that restores access that the versions in between removed (signer.md,
//!    "Bundles"). A document is never refused for its distance from the stored one.
//! 6. The document and its base are compared (`report`), with every kind of change in the order of its strength.
//!
//! No-downgrade is the app's rule, per server: it refuses a grants document at a lower version, or another document at
//! the stored version, from the head that this describer gives back (see [`crate::Decoded::bundle_heads`]). The describer
//! shows such a document as what it is and refuses none of them for it.
//!
//! A grants fault is a [`Refusal::Grants`], and `SchemaMisuse` is [`Refusal::SchemaMisuse`], both through [`refuse`].

mod accounts;
mod agents;
mod approvers;
mod explain;
mod headlines;
mod host_cert;
mod keys;
mod report;
mod roles;
mod root;
mod stored;
mod tie;

use self::explain::{Against, Facts, NoBase, Told, told};
pub(crate) use self::headlines::Under;
use self::headlines::headlines;
use self::report::Report;
use self::stored::Stored;
use super::{Fault, Grants, NAMESPACE};
use crate::decoded::Decoded;
use crate::description::{Description, Detail};
use crate::document::{Fault as DocumentFault, decoded};
use crate::head::BundleHead;
use crate::headline::Headline;
use crate::names::hash_text;
use crate::policy::Stored as StoredPolicy;
use crate::refusal::{BundleChainFault, Refusal, TiedPolicy};
use crate::request::Context;
use crate::sshsig::Request;
use crate::text::Text;

/// Describes the grants document of `request`, against its base when the context's store holds one for its server, and
/// in full otherwise.
///
/// # Errors
///
/// [`Refusal::Grants`] for a message that is not a grants document that the reader accepts,
/// [`Refusal::BundleNoPolicy`] for a call with no stored policy, [`Refusal::BundleTie`] for a document that is not the
/// stored policy's, [`Refusal::StoredPolicy`] for a stored policy that is not what its head says,
/// [`Refusal::BundleChain`] for a document that has expired, [`Refusal::StoredBundle`] for a stored grants document that
/// is not what its head says, and the refusal that the context's store gives when it fails.
pub(crate) fn describe(context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    let next = read_request(request)?;
    let policy = context.policy.as_ref().ok_or(Refusal::BundleNoPolicy)?;
    let described = describe_under(
        context,
        next,
        request.message,
        Under::Head(StoredPolicy::open(policy)?.doc()),
    )?;
    let server = described.grants.doc().server.clone();
    Ok(decoded(NAMESPACE, request, described.description()?)
        .with_bundle_head(&server, described.head))
}

/// Reads the message of `request` as a grants document, which refuses a namespace other than `tlmaccess-grants`.
///
/// # Errors
///
/// [`Refusal::Grants`] for a message that is not a grants document that the reader accepts.
pub(crate) fn read_request(request: &Request<'_>) -> Result<Grants, Refusal> {
    read(request.namespace, request.message)
}

/// Reads `message` as the grants document of a bundle whose namespace is [`NAMESPACE`] by the place it came from, which
/// is a request that carries a bundle's bytes with no preimage.
///
/// # Errors
///
/// [`Refusal::Grants`] for a message that is not a grants document that the reader accepts.
pub(crate) fn read_bundle(message: &[u8]) -> Result<Grants, Refusal> {
    read(NAMESPACE, message)
}

fn read(namespace: &str, message: &[u8]) -> Result<Grants, Refusal> {
    Grants::read(namespace, message).map_err(|fault| refuse(fault, Refusal::Grants))
}

/// A grants document that was tied to a policy and described.
pub(crate) struct Described {
    pub(crate) grants: Grants,
    /// The change sentence of the comparison, which the description holds in its details, and which the publish
    /// batches read as the bundle's change.
    pub(crate) sentence: Text,
    /// The rows of the document and its comparison, without the rows that the description adds before them, which the
    /// publish batches read as the bundle's details.
    pub(crate) rows: Vec<Detail>,
    /// The headlines of the document's change, before they are ordered, which a publish batch orders with those of its
    /// other documents.
    pub(crate) headlines: Vec<Headline>,
    /// The head that the app stores for the document's server once it is signed.
    pub(crate) head: BundleHead,
    /// Whether the description shows the document in full, because the app holds no base that it follows or replaces.
    pub(crate) in_full: bool,
    /// Where the document stands against the stored one, which only its own description shows.
    applies: Text,
}

impl Described {
    /// The description of the grants document alone ([`explain::description`]).
    ///
    /// # Errors
    ///
    /// [`Refusal::Description`] when a text breaks the rules of a description, which is a bug of this describer.
    pub(crate) fn description(&self) -> Result<Description, Refusal> {
        explain::description(self)
    }
}

/// Ties `next`, which was read from `message`, to the policy of `under`, which is the policy that the document is the
/// compile of, and describes it against the base that the context's store holds for its server, or in full when it has
/// none that the document follows or replaces. [`describe`] is this for the stored policy of the context, and a request
/// that signs a policy beside its grants documents calls it for the policy of the same request after its baseline, so
/// that a login that the policy's change brings is told once, by the policy (signer.md, "Approval headlines").
///
/// # Errors
///
/// [`Refusal::BundleTie`] for a document that is not the policy's, [`Refusal::BundleChain`] for one that has expired,
/// [`Refusal::StoredBundle`] for a base that is not what its head says, and the refusal that the context's store gives
/// when it fails.
pub(crate) fn describe_under(
    context: &Context,
    next: Grants,
    message: &[u8],
    under: Under<'_>,
) -> Result<Described, Refusal> {
    let (policy, tied) = match under {
        Under::Head(policy) => (policy, TiedPolicy::Stored),
        Under::Change { next: policy, .. } => (policy, TiedPolicy::Request),
    };
    let doc = next.doc();
    tie::check(doc, policy).map_err(|fault| Refusal::BundleTie(tied, fault))?;
    if doc.expires <= context.now {
        return Err(Refusal::BundleChain(BundleChainFault::Expired));
    }

    let head = context.stored_bundle(&doc.server)?;
    let stored = head
        .as_ref()
        .map(|head| Stored::open(head, &doc.tenant, &doc.server))
        .transpose()?;
    let against = stored
        .as_ref()
        .map_or(Against::InFull(NoBase::Unstored), |stored| {
            stored.against(doc)
        });

    let report = Report::between(against.base(), doc);
    let signed = BundleHead::of_signed(doc.version, message);
    let lines = headlines(doc, against, &report, under)?;
    let Told {
        sentence,
        rows,
        applies,
    } = told(&Facts {
        doc,
        hash: hash_text(signed.hash()),
        against,
        report: &report,
    })?;
    let in_full = matches!(against, Against::InFull(_));
    Ok(Described {
        grants: next,
        sentence,
        rows,
        headlines: lines,
        head: signed,
        in_full,
        applies,
    })
}

/// The base that the app holds as `head` for `server` of `tenant`, held to what its head says and to that tenant and
/// server as the base of a grants document is, for a caller that judges the server by it with no document to describe.
///
/// # Errors
///
/// [`Refusal::StoredBundle`] for a base that is not what its head says, or that is of another tenant or server.
pub(crate) fn open_base(head: &BundleHead, tenant: &str, server: &str) -> Result<Grants, Refusal> {
    Stored::open(head, tenant, server).map(Stored::into_grants)
}

/// The refusal of a fault of the grants reader, which `wrap` says the role of. A fault of the reader's own use of its
/// schema is a bug of the decoder and no property of any document, so it is [`Refusal::SchemaMisuse`] whichever document
/// it came from. This is the 1 conversion of a grants fault into a [`Refusal`].
fn refuse(fault: DocumentFault, wrap: fn(Fault) -> Refusal) -> Refusal {
    Refusal::of_fault(NAMESPACE, fault, |fault| wrap(Fault::from(fault)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical;
    use crate::document::Reason;

    /// No document causes a fault of the reader's own use of its schema, so it is the decoder's bug whichever grants
    /// document the reader was reading, and the refusal is the one that the other documents give.
    #[test]
    fn a_schema_misuse_is_a_decoder_bug_and_any_other_fault_is_the_grants_variant_that_the_caller_names()
     {
        let misuse =
            || DocumentFault::new(Reason::Document(canonical::Reason::SchemaMisuse), "misuse");
        let bug = Refusal::SchemaMisuse {
            namespace: NAMESPACE,
        };
        assert_eq!(refuse(misuse(), Refusal::Grants), bug);
        assert_eq!(
            refuse(misuse(), |fault| Refusal::StoredBundle(
                crate::refusal::StoredFault::Grants(fault)
            )),
            bug
        );

        let invalid = DocumentFault::invalid("a rule");
        assert_eq!(
            refuse(invalid.clone(), Refusal::Grants),
            Refusal::Grants(Fault::from(invalid))
        );
    }
}
