//! A strict reader of canonical JSON, which is the 1 spelling of a signed document that canonical-form.md accepts.
//!
//! The reader is hand-written and has no dependency. It is the owner of every rule of "The reading rules" and of
//! "Limits" in that file, so the decoder of each document type (grants, policy, revocation, sync proof, tokens and
//! records) states only its schema and its own rules, and cannot get a spelling wrong.
//!
//! A decoder writes its type as a constant slice of [`Field`]s and calls [`read`]. The result is an [`Object`] of typed
//! values, and each accessor names a field and the type it expects:
//!
//! ```
//! use tlmaccess_decode::canonical::{read, Field, Limits, Schema};
//!
//! const TAGS: Schema = Schema::list_at_most(&Schema::Str, 4);
//! static FIELDS: [Field; 3] = [
//!     Field::required("name", Schema::Str),
//!     Field::optional("tags", TAGS),
//!     Field::required("version", Schema::Uint),
//! ];
//!
//! let doc = br#"{"name":"web","tags":["a","b"],"version":3}"#;
//! let object = read(doc, &Limits::GRANTS, &FIELDS).unwrap();
//! assert_eq!(object.string("name").unwrap(), "web");
//! assert_eq!(object.list("tags").unwrap().len(), 2);
//! assert_eq!(object.uint("version").unwrap(), 3);
//! ```
//!
//! A decoder should run [`check_schema`] over its schema in a test, which fails on a name or a cap that the reference
//! decoder would refuse to compile.
//!
//! # What it refuses
//!
//! A document that a writer would not have written byte for byte is refused with 1 of the 6 [`Reason`]s. The reader
//! checks the signature's bytes and not a re-encoding of them, so a decoder verifies the signature over the bytes
//! first and passes the same bytes here. The reference reader in Go also encodes what it decoded and compares the
//! result with the input, as a backup; this reader applies the rules exactly and needs no such step.
//!
//! When a document breaks several rules, the reason it reports is the first rule the reader meets, which is not part
//! of the contract. A typed accessor that a decoder uses wrongly fails with [`Reason::SchemaMisuse`], which no document
//! can cause, so it is never a verdict on the document. The document itself must be an object. A document that starts with another JSON value is refused
//! as `FieldType`, as the reference reader does, where canonical-form.md does not say.

mod cut;
mod error;
mod limits;
mod reader;
mod scan;
mod schema;
mod value;
mod write;

pub use error::{Error, Reason};
pub use limits::Limits;
pub use schema::{Field, Schema, check_schema};
pub use value::{Object, Value};

pub(crate) use cut::{with_member, without_member};
pub(crate) use scan::{MAX_SAFE_INT, decimal, hex_digit};
pub(crate) use write::push_string;

/// Reads `doc`, the exact bytes that were signed, as 1 object of the type `fields`.
///
/// Every cap of `limits` is checked as the reader reaches the thing it counts, so a document over a cap costs no more
/// than the bytes read up to that point, and what the reader builds is bounded by [`Limits::max_held`].
///
/// # Errors
/// A [`Reason`] for the first rule that the document breaks: `NotCanonical` for bytes that are not the canonical form,
/// `DuplicateKey`, `UnknownField`, `MissingField`, `FieldType` and `Limit`.
pub fn read(doc: &[u8], limits: &Limits, fields: &'static [Field]) -> Result<Object, Error> {
    if doc.len() > limits.max_bytes {
        return Err(Error::new(
            Reason::Limit,
            0,
            "more bytes than the document may have",
        ));
    }
    reader::Reader::new(doc, *limits).document(fields)
}
