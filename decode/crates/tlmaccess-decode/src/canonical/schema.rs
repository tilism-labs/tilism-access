//! The schema of a document, written by the decoder of each document type as a constant.

use std::cmp::Ordering;

/// How many levels of nested objects [`check_schema`] follows, so that a type that contains itself ends the check.
const CHECK_DEPTH: usize = 16;

/// The type of 1 value of a document. A schema is a constant, so what a document may hold is fixed before any input
/// is read, and the reader reads nothing that the schema does not name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Schema {
    /// A string.
    Str,
    /// `true` or `false`.
    Bool,
    /// An integer from -(2^53 - 1) to 2^53 - 1.
    Int,
    /// An integer from 0 to 2^53 - 1. A negative number is refused as the wrong type.
    Uint,
    /// An integer from 0 to 2^64 - 1 that travels as a string of decimal digits.
    Decimal,
    /// An array, with at most `max` elements when `max` is set.
    List {
        /// The type of each element.
        elem: &'static Schema,
        /// The field's own cap on elements, which the document's cap on entries may only lower.
        max: Option<usize>,
    },
    /// An object with arbitrary keys, read in key order, with at most `max` members when `max` is set.
    Map {
        /// The type of each value.
        elem: &'static Schema,
        /// The field's own cap on members.
        max: Option<usize>,
    },
    /// An object with the fixed keys of these fields.
    Object(&'static [Field]),
}

impl Schema {
    /// An array of `elem`.
    #[must_use]
    pub const fn list(elem: &'static Self) -> Self {
        Self::List { elem, max: None }
    }

    /// An array of `elem` with at most `max` elements.
    #[must_use]
    pub const fn list_at_most(elem: &'static Self, max: usize) -> Self {
        Self::List {
            elem,
            max: Some(max),
        }
    }

    /// An object of arbitrary keys with values of `elem`.
    #[must_use]
    pub const fn map(elem: &'static Self) -> Self {
        Self::Map { elem, max: None }
    }

    /// An object of arbitrary keys with values of `elem`, at most `max` of them.
    #[must_use]
    pub const fn map_at_most(elem: &'static Self, max: usize) -> Self {
        Self::Map {
            elem,
            max: Some(max),
        }
    }

    /// Whether the type is a string, a boolean or a number, which are the only members of an optional object that
    /// can make it empty.
    pub(super) const fn is_scalar(&self) -> bool {
        matches!(
            self,
            Self::Str | Self::Bool | Self::Int | Self::Uint | Self::Decimal
        )
    }
}

/// 1 key of an object type: its exact name, its type, and whether the writer leaves it out when it is empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field {
    /// The key, spelled as a writer writes it. It is compared with the document's key after unescaping, so a key in
    /// another letter case is a different key.
    pub name: &'static str,
    /// The type of the value.
    pub schema: Schema,
    /// An optional field is left out when it holds its empty value, and a document that writes it empty is refused.
    /// A required field is always written, and `[]`, `{}`, `""`, `0` and `false` are values of it.
    pub optional: bool,
}

impl Field {
    /// A field that every document of the type writes.
    #[must_use]
    pub const fn required(name: &'static str, schema: Schema) -> Self {
        Self {
            name,
            schema,
            optional: false,
        }
    }

    /// A field that a writer leaves out when it is empty.
    #[must_use]
    pub const fn optional(name: &'static str, schema: Schema) -> Self {
        Self {
            name,
            schema,
            optional: true,
        }
    }
}

/// Checks the schema of a document type the way the reference decoder checks a Go type when it compiles it: every
/// field name is plain printable ASCII (no quote, no backslash, not empty), the names are in UTF-16 order with none
/// twice, and no cap is 0. A decoder runs it over its schema in a test, so a schema copied from a Go type cannot drift
/// without a failure. The reader reaches a field by its name, so a name that a writer would escape could never match,
/// and the second of 2 fields of 1 name could never be reached.
///
/// A type that contains itself is checked to a depth of 16 objects.
///
/// # Errors
/// A sentence that names the field and the rule it breaks, for the first field in schema order that breaks one.
pub fn check_schema(fields: &[Field]) -> Result<(), String> {
    check_fields(fields, 0)
}

fn check_fields(fields: &[Field], depth: usize) -> Result<(), String> {
    let mut last: Option<&str> = None;
    for field in fields {
        let name = field.name;
        if !is_plain(name) {
            return Err(format!("{name:?}: not plain printable ASCII"));
        }
        // Plain ASCII sorts in UTF-16 order by its bytes.
        match last.map(|last| last.cmp(name)) {
            Some(Ordering::Equal) => return Err(format!("{name:?}: written twice")),
            Some(Ordering::Greater) => return Err(format!("{name:?}: out of UTF-16 order")),
            Some(Ordering::Less) | None => {}
        }
        last = Some(name);
        check_type(&field.schema, depth).map_err(|rule| format!("{name:?}: {rule}"))?;
    }
    Ok(())
}

fn check_type(schema: &Schema, depth: usize) -> Result<(), String> {
    match *schema {
        Schema::List { elem, max } | Schema::Map { elem, max } => {
            if max == Some(0) {
                return Err("a cap of 0, which refuses every element".to_owned());
            }
            check_type(elem, depth)
        }
        Schema::Object(fields) if depth < CHECK_DEPTH => check_fields(fields, depth + 1),
        Schema::Object(_)
        | Schema::Str
        | Schema::Bool
        | Schema::Int
        | Schema::Uint
        | Schema::Decimal => Ok(()),
    }
}

/// Whether a writer spells `name` as it is between quotes: printable ASCII with no quote or backslash.
fn is_plain(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|c| (0x20..0x7F).contains(&c) && c != b'"' && c != b'\\')
}
