//! The schema of a revocation record: the object tables of revocation.md, which are `pkg/bundle`'s `Revocation`, `Target`
//! and `Ref` as the canonical reader reads them. Each field list is in UTF-16 order, as `check_schema` requires, and each
//! cap is the `max=` of the Go field.

use crate::canonical::{Field, Schema};

const STR: Schema = Schema::Str;

/// The most elements of `add`, `clear` and `retire`, each and together, and the first position that an entry cannot
/// have (revocation.md, "The record").
pub(super) const MOST_ENTRIES: usize = 1000;

const REFERENCE: [Field; 2] = [
    Field::required("index", Schema::Uint),
    Field::required("record", STR),
];
const ENTRY: [Field; 8] = [
    Field::optional("ca", STR),
    Field::optional("command", STR),
    Field::optional("id", STR),
    Field::optional("key", STR),
    Field::optional("not_after", Schema::Int),
    Field::optional("of", Schema::Object(&REFERENCE)),
    Field::optional("principal", STR),
    Field::optional("serial", Schema::Decimal),
];

/// The record object, read with [`Limits::REVOCATION`](crate::canonical::Limits::REVOCATION).
pub static FIELDS: [Field; 7] = [
    Field::optional(
        "add",
        Schema::list_at_most(&Schema::Object(&ENTRY), MOST_ENTRIES),
    ),
    Field::optional(
        "clear",
        Schema::list_at_most(&Schema::Object(&REFERENCE), MOST_ENTRIES),
    ),
    Field::optional("retire", Schema::list_at_most(&STR, MOST_ENTRIES)),
    Field::required("role", STR),
    Field::required("scope", STR),
    Field::required("tenant", STR),
    Field::required("ts", Schema::Uint),
];
