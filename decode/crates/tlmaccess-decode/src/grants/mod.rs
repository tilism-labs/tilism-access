//! The grants document (bundle.md): a message signed in the namespace `tlmaccess-grants`, read into a typed document
//! and held to the rules that read it alone.
//!
//! [`Grants::parse`] reads the bytes with the canonical reader, with the schema of `schema::FIELDS` and the caps of
//! [`Limits::GRANTS`](crate::canonical::Limits::GRANTS), which are the reference decoder's. It then types them (`read`)
//! and applies the rules (`rules`), so a [`Grants`] is a document that every rule of bundle.md's "Rules a document
//! satisfies on its own" accepts. It is not a trusted document: the bytes are trusted only as far as their source is
//! (see [`Grants::parse`]). Every refusal is a [`Fault`] with the reason code that the shared corpus gives.
//!
//! What is read here and what is not:
//!
//! - Every rule of bundle.md's "Rules a document satisfies on its own" is applied, in the order `rules::apply` lists
//!   them, and a `host_cert` is held to being exactly 1 host certificate for a key that a key line may hold.
//! - Who signed the bytes, what time it is and how the document compares with a policy or a stored one are not asked
//!   (bundle.md, "Version, chain and hash"), so a document is neither checked against the chain nor against a clock. The
//!   document's `expires` is read as a number, and the host certificate's signature, window, names and signer are not
//!   read (bundle.md, "Host certificates").
//! - The `tlmaccess-grants-delegated` namespace is refused as another namespace, because the helper never signs in it.
//!
//! The key lines of the document are parsed by [`KeyLine`](crate::KeyLine), and the account names, principals, commands
//! and hashes by the grammars of [`names`](crate::names). The `tlmaccess-grants` row of the namespace table is described
//! by `describe`. A [`Fault`] has no conversion into [`Refusal`](crate::Refusal), because the policy reader's fault has
//! one and a grants fault must never become a policy refusal, so the describer of grants documents names the grants
//! variant of the refusal itself.
//!
//! A refusal that Go reports with a different reason is a mismatch only when the spec names the reason. For a document
//! that breaks several rules, the reason is not part of the contract, and this reader reports a bad key line before a
//! bad tenant because it types the document before it applies the rules, where Go applies the header rule first.

mod accounts;
mod delegations;
mod describe;
mod document;
mod fault;
pub(crate) mod lookups;
mod places;
mod read;
mod roles;
mod root_accounts;
mod rules;
mod schema;
mod vendor;

pub use document::{Account, Agent, BoundedLine, Delegation, Doc, Entries, Role, Scope};
pub use fault::Fault;
pub use schema::FIELDS;

pub(crate) use describe::{Described, Under, describe, describe_under, open_base, read_bundle};
pub(crate) use rules::check_delegated;

pub use crate::document::Reason;
pub use crate::host_cert::HostCert;

use crate::canonical::{self, Limits, Object};
use crate::document::Fault as DocumentFault;

/// The SSHSIG namespace of a grants document. It names the signer's role, which is the admin keys
/// of the applied document.
pub const NAMESPACE: &str = "tlmaccess-grants";

/// The member of a grants document that holds its host certificate, which `sign-host-certs` carries a bundle without
/// and its follow-on adds (signer.md, "`sign-host-certs`", step 8).
pub(crate) const HOST_CERT: &str = "host_cert";

/// The SSHSIG namespace of a delegated grants document, whose signers are the keys of 1 delegation (bundle.md, "Signed
/// objects and namespaces"). The helper never signs in it, so [`Grants::parse`] refuses it, and `follow` reads the
/// documents that other signers made in it.
pub(crate) const DELEGATED_NAMESPACE: &str = "tlmaccess-grants-delegated";

/// A document that [`Grants::parse`] accepted. Only `parse` makes one, so holding a `Grants` is holding a [`Doc`] that
/// every rule of bundle.md accepted.
#[derive(Clone, Debug)]
pub struct Grants {
    doc: Doc,
}

impl Grants {
    /// The document.
    #[must_use]
    pub const fn doc(&self) -> &Doc {
        &self.doc
    }

    /// Reads `message`, the exact bytes that were signed in `namespace`, as a grants document.
    ///
    /// The bytes are trusted only as far as their source is, and this reads them without deciding who signed them. The
    /// signer calls it on the message the owner is about to sign, which nobody has signed yet, and a reader of a stored
    /// document has to verify the signature first. It refuses a `namespace` other than `tlmaccess-grants`, so a message
    /// that was signed for another purpose is never read as a grants document.
    ///
    /// # Errors
    ///
    /// A [`Fault`] with [`Reason::Namespace`] for another namespace, the reason of the canonical reader for a message
    /// that is not canonical or breaks the schema or a cap, and [`Reason::Name`], [`Reason::Key`] and
    /// [`Reason::Invalid`] for a rule. `SchemaMisuse` is a bug of this module and no document causes it.
    pub fn parse(namespace: &str, message: &[u8]) -> Result<Self, Fault> {
        Self::read(namespace, message).map_err(Fault::from)
    }

    /// [`Grants::parse`], refusing with the verdict that the readers below it give.
    fn read(namespace: &str, message: &[u8]) -> Result<Self, DocumentFault> {
        if namespace != NAMESPACE {
            return Err(DocumentFault::namespace("grants", NAMESPACE));
        }
        Self::read_verified(message).map(|(grants, _)| grants)
    }

    /// Reads `message` as a grants document with no check of a namespace, and gives the canonical object that it was
    /// read from. It is for a caller that has verified a signature in the namespace `tlmaccess-grants` or
    /// `tlmaccess-grants-delegated` over `message`, which hold the same document (bundle.md, "Signed objects and
    /// namespaces"), and that compares the document with another field by field.
    pub(crate) fn read_verified(message: &[u8]) -> Result<(Self, Object), DocumentFault> {
        let object = canonical::read(message, &Limits::GRANTS, &FIELDS)?;
        let doc = read::document(&object)?;
        rules::apply(&doc)?;
        Ok((Self { doc }, object))
    }
}
