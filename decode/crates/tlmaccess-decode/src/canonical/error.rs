//! The refusals of the reader.

use std::fmt;

/// Why a read failed: the 6 reasons of canonical-form.md, "Refusals", which are about a document, and
/// [`Reason::SchemaMisuse`], which is about the decoder.
///
/// The variants carry the names the shared corpus gives in its `reason` field, so [`Reason::name`] can be compared with
/// a case's verdict. When a document breaks several rules, which reason comes first is not part of the contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The bytes are not the canonical form of what they say, or are not JSON at all.
    NotCanonical,
    /// An object writes 1 key twice.
    DuplicateKey,
    /// An object has a key that its schema lacks, including a known name in another letter case.
    UnknownField,
    /// An object lacks a required field.
    MissingField,
    /// A value has the wrong JSON type for its field, `null` included.
    FieldType,
    /// A document is over a cap, or over the memory bound.
    Limit,
    /// A decoder asked a typed accessor for a field its schema lacks, or for another type than the field has. [`read`]
    /// never gives this reason, and no document can cause it, so a decoder must not report it as a fault of the
    /// document.
    ///
    /// [`read`]: super::read
    SchemaMisuse,
}

impl Reason {
    /// The name that canonical-form.md and the corpus give this reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NotCanonical => "NotCanonical",
            Self::DuplicateKey => "DuplicateKey",
            Self::UnknownField => "UnknownField",
            Self::MissingField => "MissingField",
            Self::FieldType => "FieldType",
            Self::Limit => "Limit",
            Self::SchemaMisuse => "SchemaMisuse",
        }
    }

    /// A sentence for a person about the reason, for a refusal to say which rule the document broke. It is fixed text,
    /// so a refusal that carries it never holds text of the document.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::NotCanonical => "the bytes are not the canonical form of a JSON object",
            Self::DuplicateKey => "an object writes a key twice",
            Self::UnknownField => "the document has a field that its type does not have",
            Self::MissingField => "the document lacks a field that its type requires",
            Self::FieldType => "a field has the wrong JSON type",
            Self::Limit => "the document is over a size cap",
            Self::SchemaMisuse => "the decoder's schema and its reads disagree",
        }
    }
}

/// A refusal: its [`Reason`], the byte of the document it was found at, and a fixed sentence about the rule.
///
/// The sentence never holds text from the document, so a refusal costs the same whatever the input. An error from a
/// typed accessor of [`Object`](super::Object) or [`Value`](super::Value) has no offset, because it is about the
/// decoder's use of the schema and not about a byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    reason: Reason,
    offset: Option<usize>,
    detail: &'static str,
}

impl Error {
    pub(super) const fn new(reason: Reason, offset: usize, detail: &'static str) -> Self {
        Self {
            reason,
            offset: Some(offset),
            detail,
        }
    }

    pub(super) const fn without_offset(reason: Reason, detail: &'static str) -> Self {
        Self {
            reason,
            offset: None,
            detail,
        }
    }

    /// Why the document was refused.
    #[must_use]
    pub const fn reason(&self) -> Reason {
        self.reason
    }

    /// The byte offset in the document where the refusal was found, when it is about a byte.
    #[must_use]
    pub const fn offset(&self) -> Option<usize> {
        self.offset
    }
}

impl Error {
    /// The sentence about the rule and the byte it was found at, without the name of the reason, for a layer that
    /// writes the name itself.
    pub(crate) fn sentence(&self) -> String {
        match self.offset {
            Some(offset) => format!("{} at byte {offset}", self.detail),
            None => self.detail.to_owned(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.reason.name(), self.sentence())
    }
}

impl std::error::Error for Error {}
