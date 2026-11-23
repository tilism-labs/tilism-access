//! The schema of the policy document: the object tables of policydoc.md, which are `pkg/policydoc`'s Go types as the
//! canonical reader reads them. Each field list is in UTF-16 order, as `check_schema` requires, and each cap is the
//! `max=` of the Go field.

use crate::canonical::{Field, Schema};
use crate::document::{ADMIN_KEYS, READ_KEYS, ROLE_FIELDS};

const STR: Schema = Schema::Str;
const UINT: Schema = Schema::Uint;
const INT: Schema = Schema::Int;

// Arrays of strings, by the cap of the field.
const S2: Schema = Schema::list_at_most(&STR, 2);
const S4: Schema = Schema::list_at_most(&STR, 4);
const S16: Schema = Schema::list_at_most(&STR, 16);
const S32: Schema = Schema::list_at_most(&STR, 32);
const S64: Schema = Schema::list_at_most(&STR, 64);
const S256: Schema = Schema::list_at_most(&STR, 256);
const S1024: Schema = Schema::list_at_most(&STR, 1024);

const CA_HOST: [Field; 2] = [
    Field::required("name", STR),
    Field::required("relay_key", STR),
];
const HOST: [Field; 9] = [
    Field::optional("addrs", S16),
    Field::optional("names", S16),
    Field::optional("port", UINT),
    Field::optional(
        "roles",
        Schema::map_at_most(&Schema::Object(&ROLE_FIELDS), 128),
    ),
    Field::optional("root_account", STR),
    Field::optional("strict", Schema::Bool),
    Field::optional("sudo", Schema::Bool),
    Field::optional("tags", S32),
    Field::optional("target", STR),
];
const AGENT: [Field; 2] = [Field::optional("from", STR), Field::required("key", STR)];
const GRANT: [Field; 9] = [
    Field::optional("approval", STR),
    Field::required("as", STR),
    Field::optional("command", STR),
    Field::optional("commands", S64),
    Field::optional("envelope", Schema::Bool),
    Field::optional("max_s", UINT),
    Field::required("on", STR),
    Field::optional("ttl_s", UINT),
    Field::required("who", STR),
];
const SCOPE: [Field; 6] = [
    Field::optional("accounts", S256),
    Field::optional("agents", S64),
    Field::optional("commands", S64),
    Field::required("hosts", S256),
    Field::required("kinds", S2),
    Field::optional("max_ttl_s", UINT),
];
const DELEGATION: [Field; 5] = [
    Field::required("expires", INT),
    Field::optional("host", STR),
    Field::required("keys", S16),
    Field::required("quorum", UINT),
    Field::required("scope", Schema::Object(&SCOPE)),
];
const SERVICES: [Field; 7] = [
    Field::optional("ca_pin", STR),
    Field::optional("ca_root", STR),
    Field::optional("ca_url", STR),
    Field::optional("console_url", STR),
    Field::optional("coordinator_pin", STR),
    Field::optional("coordinator_root", STR),
    Field::optional("coordinator_url", STR),
];

/// The policy object, read with [`Limits::GRANTS`](crate::canonical::Limits::GRANTS).
pub static FIELDS: [Field; 21] = [
    Field::required("admin_keys", ADMIN_KEYS),
    Field::required("admin_threshold", UINT),
    Field::optional("agents", Schema::map_at_most(&Schema::Object(&AGENT), 256)),
    Field::optional("break_glass", S16),
    Field::optional("ca_host", Schema::Object(&CA_HOST)),
    Field::optional(
        "delegations",
        Schema::map_at_most(&Schema::Object(&DELEGATION), 64),
    ),
    Field::required("expires", INT),
    Field::optional(
        "grants",
        Schema::list_at_most(&Schema::Object(&GRANT), 4096),
    ),
    Field::required("hosts", Schema::map_at_most(&Schema::Object(&HOST), 4096)),
    Field::optional("narrowing_key", STR),
    Field::optional("previous", STR),
    Field::optional("read_keys", READ_KEYS),
    Field::optional("revoked_host_keys", S1024),
    Field::optional(
        "roles",
        Schema::map_at_most(&Schema::Object(&ROLE_FIELDS), 128),
    ),
    Field::optional("routine_ca", STR),
    Field::optional("routine_ca_operator", STR),
    Field::optional("routine_sync_hours", UINT),
    Field::optional("services", Schema::Object(&SERVICES)),
    Field::optional("sync_keys", S4),
    Field::required("tenant", STR),
    Field::required("version", UINT),
];
