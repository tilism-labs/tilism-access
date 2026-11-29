//! The schema of a revocation record: the object tables of revocation.md, which are `pkg/bundle`'s `Revocation` and
//! `Target` as the canonical reader reads them. Each field list is in UTF-16 order, as `check_schema` requires, and each
//! cap is the `max=` of the Go field. A key that no table lists, such as a `clear` or an `of`, is `UnknownField`.

use crate::canonical::{Field, Schema};

const STR: Schema = Schema::Str;

/// The most elements of `add` and `retire`, each and together (revocation.md, "The record").
pub(super) const MOST_ENTRIES: usize = 1000;

const ENTRY: [Field; 7] = [
    Field::optional("ca", STR),
    Field::optional("command", STR),
    Field::optional("id", STR),
    Field::optional("key", STR),
    Field::optional("not_after", Schema::Int),
    Field::optional("principal", STR),
    Field::optional("serial", Schema::Decimal),
];

/// The record object, read with [`Limits::REVOCATION`](crate::canonical::Limits::REVOCATION).
pub static FIELDS: [Field; 6] = [
    Field::optional(
        "add",
        Schema::list_at_most(&Schema::Object(&ENTRY), MOST_ENTRIES),
    ),
    Field::optional("retire", Schema::list_at_most(&STR, MOST_ENTRIES)),
    Field::required("role", STR),
    Field::required("scope", STR),
    Field::required("tenant", STR),
    Field::required("ts", Schema::Uint),
];
