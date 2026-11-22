//! The refusals of the typed document readers, with the reason codes of the shared corpus.
//!
//! This file is the 1 place where the faults of the layers below (the canonical reader, the name grammars and the key
//! lines) become a verdict on a signed document, so no rule picks a reason of its own for a fault that a layer
//! reports. The policy reader and the grants reader give the same verdicts for the same faults, and so they share the
//! type.

use std::fmt;

use crate::canonical;
use crate::names::NameFault;

/// Why a document is refused, by the names that the `reason` of the manifests in `testvectors/policydoc` and
/// `testvectors/bundle` gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The message was signed in a namespace other than the document's own.
    Namespace,
    /// The reader of canonical-form.md refused the bytes, for the reason it gives.
    Document(canonical::Reason),
    /// A name, a label, a command, an address or a target is outside its grammar, or 2 hosts share one.
    Name,
    /// A key line is not exactly 1 public key, a host certificate is not exactly 1 host certificate, or a key is in 2
    /// places.
    Key,
    /// The document is well formed and breaks a rule of the format.
    Invalid,
    /// A revocation record is for another tenant than the stored policy's, or names what its role may not revoke
    /// (revocation.md, "Refusals").
    Scope,
}

impl Reason {
    /// The name that the corpus gives the reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Namespace => "Namespace",
            Self::Document(reason) => reason.name(),
            Self::Name => "Name",
            Self::Key => "Key",
            Self::Invalid => "Invalid",
            Self::Scope => "Scope",
        }
    }
}

/// A refusal of a document: its [`Reason`] and a sentence about the rule.
///
/// The sentence names a field by its kind and never holds text from the document, so a refusal costs the same whatever
/// the input and cannot be made to say anything by it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fault {
    reason: Reason,
    detail: String,
}

impl Fault {
    pub(crate) fn new(reason: Reason, detail: &str) -> Self {
        Self {
            reason,
            detail: detail.to_owned(),
        }
    }

    /// A message that was signed in a namespace other than the one that documents of the kind `document` are signed in.
    pub(crate) fn namespace(document: &str, namespace: &str) -> Self {
        Self::new(
            Reason::Namespace,
            &format!("a {document} document is signed in the namespace {namespace}"),
        )
    }

    /// A breach of a rule of the format that no grammar owns.
    pub(crate) fn invalid(detail: &str) -> Self {
        Self::new(Reason::Invalid, detail)
    }

    /// A revocation record that the stored policy does not let its role revoke.
    pub(crate) fn scope(detail: &str) -> Self {
        Self::new(Reason::Scope, detail)
    }

    /// A breach of a name grammar, in the field that `what` names.
    pub(crate) fn name(what: &str, fault: NameFault) -> Self {
        Self::new(Reason::Name, &format!("{what}: {fault}"))
    }

    /// A breach of the key-line grammar or of the rules of a host certificate, in the field that `what` names.
    pub(crate) fn key(what: &str, fault: impl fmt::Display) -> Self {
        Self::new(Reason::Key, &format!("{what}: {fault}"))
    }

    /// Why the document was refused.
    #[must_use]
    pub const fn reason(&self) -> Reason {
        self.reason
    }

    /// The sentence about the rule.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// A fault of the canonical reader is a fault of the document, except [`canonical::Reason::SchemaMisuse`], which this
/// module's own use of the schema can cause and no document can. It keeps its name, so it is never read as a verdict
/// on a document that was well formed.
impl From<canonical::Error> for Fault {
    fn from(error: canonical::Error) -> Self {
        Self::new(Reason::Document(error.reason()), &error.to_string())
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.reason.name(), self.detail)
    }
}

impl std::error::Error for Fault {}
