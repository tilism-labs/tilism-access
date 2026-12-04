//! The policy document (policydoc.md): a message signed in the namespace `tlmaccess-policy`, read into a typed
//! document and held to the rules that read it alone.
//!
//! [`Policy::parse`] reads the bytes with the canonical reader, with the schema of `schema::FIELDS` and the caps of
//! [`Limits::GRANTS`](crate::canonical::Limits::GRANTS), which are the reference decoder's. It then types them (`read`)
//! and applies the rules (`rules`), so a [`Policy`] is a document that rules 1 to 15 accept. It is not a trusted
//! document: the bytes are trusted only as far as their source is (see [`Policy::parse`]). Every refusal is a
//! [`Fault`] with the reason code that the shared corpus gives.
//!
//! What is read here and what is not:
//!
//! - Every rule of policydoc.md's "Rules a document satisfies on its own" is applied, in the order `rules::apply`
//!   lists them, and the root of each service is held to being 1 PEM
//!   certificate whose DER form hashes to its pin.
//! - That a root is self-signed, is a CA and may sign certificates is not checked. policydoc.md lets the owner's signer
//!   skip it.
//! - What the document changes against the one it follows is the describer's (`describe`), and the reader holds no
//!   second document. Who signed the bytes is not decided here either (policydoc.md, "Signing and verification").
//!
//! The key lines and the seal keys of the document are parsed by [`KeyLine`](crate::KeyLine) and
//! [`SealKey`](crate::SealKey), which refuse an ECDSA point that is off its curve, as Go does. The `tlmaccess-policy` row
//! of the namespace table is described by `describe`.
//!
//! A refusal that Go reports with a different reason is a mismatch only when the spec names the reason. For a document
//! that breaks several rules, the reason is not part of the contract, and this reader reports a bad key line before a
//! bad tenant because it types the document before it applies the rules, where Go applies the header rule first.

mod agents;
mod delegations;
pub(crate) mod describe;
mod document;
mod grants;
mod hosts;
mod limits;
mod logins;
mod lookups;
mod read;
mod requests;
mod roles;
mod rules;
mod schema;
mod services;
mod stored;
pub(crate) mod targets;
mod vendor;

pub use document::{
    AdminKey, Agent, CaHost, Delegation, Doc, Entries, Grant, Host, ReadKey, Role, Scope, Service,
    Services,
};
pub use schema::FIELDS;

pub(crate) use describe::describe;
pub(crate) use logins::Signed;
pub(crate) use roles::RootNames;
pub(crate) use stored::Stored;
pub use stored::{Account, account_of, servers_of, tenant_of};

pub use crate::document::{Fault, Reason};

use crate::canonical::{self, Limits};

/// The SSHSIG namespace of a policy document. It names the signer's role, which is the admin keys
/// of the head.
pub const NAMESPACE: &str = "tlmaccess-policy";

/// A document that [`Policy::parse`] accepted. Only `parse` makes one, so holding a `Policy` is holding a [`Doc`] that
/// rules 1 to 15 accepted.
#[derive(Clone, Debug)]
pub struct Policy {
    doc: Doc,
}

impl Policy {
    /// The document.
    #[must_use]
    pub const fn doc(&self) -> &Doc {
        &self.doc
    }

    /// Reads `message`, the exact bytes that were signed in `namespace`, as a policy document.
    ///
    /// The bytes are trusted only as far as their source is, and this reads them without deciding who signed them. The
    /// signer calls it on the message the owner is about to sign, which nobody has signed yet, and a reader of a
    /// stored document has to verify the signature first (policydoc.md, "Signing and verification"). It refuses a
    /// `namespace` other than `tlmaccess-policy`, so a message that was signed for another purpose is never read as a
    /// policy.
    ///
    /// # Errors
    ///
    /// A [`Fault`] with [`Reason::Namespace`] for another namespace, the reason of the canonical reader for a message
    /// that is not canonical or breaks the schema or a cap, and [`Reason::Name`], [`Reason::Key`] and
    /// [`Reason::Invalid`] for a rule. `SchemaMisuse` is a bug of this module and no document causes it.
    pub fn parse(namespace: &str, message: &[u8]) -> Result<Self, Fault> {
        if namespace != NAMESPACE {
            return Err(Fault::namespace("policy", NAMESPACE));
        }
        let object = canonical::read(message, &Limits::GRANTS, &FIELDS)?;
        let doc = read::document(&object)?;
        rules::apply(&doc)?;
        Ok(Self { doc })
    }

    /// The version that `message` claims, or `None` when it is not a document that the canonical reader accepts. It is
    /// a claim by whoever made the bytes, for a caller that only decides whether to ignore the document and never
    /// trusts what it reads: `follow` skips an entry that claims a version below its baseline's, which can lose that
    /// entry and never gives it any trust.
    pub(crate) fn claimed_version(message: &[u8]) -> Option<u64> {
        canonical::read(message, &Limits::GRANTS, &FIELDS)
            .ok()?
            .uint("version")
            .ok()
    }
}
