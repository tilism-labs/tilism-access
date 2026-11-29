//! The schema of the grants document: the object tables of bundle.md, which are `pkg/bundle`'s Go types as the
//! canonical reader reads them. Each field list is in UTF-16 order, as `check_schema` requires, and each cap is the
//! `max=` of the Go field.

use crate::canonical::{Field, Schema};
use crate::document::{MAX_RECOVERY_KEYS, ROLE_FIELDS};

const STR: Schema = Schema::Str;
const UINT: Schema = Schema::Uint;
const INT: Schema = Schema::Int;

// Arrays of strings, by the cap of the field.
const S2: Schema = Schema::list_at_most(&STR, 2);
const S4: Schema = Schema::list_at_most(&STR, 4);
const S16: Schema = Schema::list_at_most(&STR, 16);
const S32: Schema = Schema::list_at_most(&STR, 32);
const S128: Schema = Schema::list_at_most(&STR, 128);
const S256: Schema = Schema::list_at_most(&STR, 256);
/// The recovery keys, capped by the constant that caps a policy's admin keys of kind `recovery`, so that the 2 can't
/// drift apart.
const RECOVERY_KEYS: Schema = Schema::list_at_most(&STR, MAX_RECOVERY_KEYS);

const AGENT: [Field; 1] = [Field::required("keys", S4)];
const LINE: [Field; 4] = [
    Field::required("ca", STR),
    Field::optional("command", STR),
    Field::optional("from", STR),
    Field::required("principal", STR),
];
const ACCOUNT: [Field; 4] = [
    Field::optional("admin_principals", S32),
    Field::optional("bounded", Schema::list_at_most(&Schema::Object(&LINE), 128)),
    Field::optional("delegated", Schema::map_at_most(&S4, 64)),
    Field::optional("routine_principals", S128),
];
const SCOPE: [Field; 3] = [
    Field::optional("accounts", S256),
    Field::required("hosts", S256),
    Field::required("kinds", S2),
];
const DELEGATION: [Field; 4] = [
    Field::required("expires", INT),
    Field::required("keys", S16),
    Field::required("quorum", UINT),
    Field::required("scope", Schema::Object(&SCOPE)),
];

/// The grants object, read with [`Limits::GRANTS`](crate::canonical::Limits::GRANTS).
pub static FIELDS: [Field; 24] = [
    Field::optional(
        "accounts",
        Schema::map_at_most(&Schema::Object(&ACCOUNT), 256),
    ),
    Field::required("admin_keys", S16),
    Field::required("admin_threshold", UINT),
    Field::optional("agents", Schema::map_at_most(&Schema::Object(&AGENT), 256)),
    Field::optional("break_glass", S16),
    Field::optional("break_glass_account", STR),
    Field::optional("confirm_by", INT),
    Field::optional(
        "delegations",
        Schema::map_at_most(&Schema::Object(&DELEGATION), 64),
    ),
    Field::required("expires", INT),
    Field::optional("host_cert", STR),
    Field::optional("host_cert_keep", Schema::Bool),
    Field::optional("narrowing_key", STR),
    Field::optional("previous", STR),
    Field::optional("read_keys", S16),
    Field::optional("recovery_keys", RECOVERY_KEYS),
    Field::optional(
        "roles",
        Schema::map_at_most(&Schema::Object(&ROLE_FIELDS), 128),
    ),
    Field::optional("root_account", STR),
    Field::optional("routine_ca", STR),
    Field::optional("routine_ca_operator", STR),
    Field::optional("routine_sync_hours", UINT),
    Field::required("server", STR),
    Field::optional("sync_keys", S4),
    Field::required("tenant", STR),
    Field::required("version", UINT),
];
