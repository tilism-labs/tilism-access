//! What the readers of canonical JSON messages share, in 2 layers that answer differently.
//!
//! The describers of the enrolment documents and the read and call tokens read 1 message each and answer with a
//! [`Refusal`](crate::refusal::Refusal); [`message`] is theirs. The policy reader and the grants reader read a whole
//! signed document and answer with a [`Fault`]; the rest of this module is theirs: the verdict on a document, the
//! members of an object keyed by name, the typed readers that sit over the canonical reader, the role object, and the
//! rules that policydoc.md and bundle.md state in the same words. A question that both documents decide has its 1 owner
//! here.

mod entries;
mod fault;
mod keys;
mod message;
mod owner_keys;
mod role;
mod rules;
mod typed;

pub use entries::Entries;
pub use fault::{Fault, Reason};
pub use owner_keys::{AdminKey, ReadKey};
pub use role::Role;

pub(crate) use keys::{Claimed, SYNC_KEY_TYPES, require_type};
pub(crate) use message::{Document, decoded};
pub(crate) use owner_keys::{
    ADMIN_KEYS, ADMIN_KINDS, MAX_KEYS, READ_KEY_TYPES, READ_KEYS, RECOVERY_KIND, check_labels,
    check_seal_keys, claim_keys, read_admin_key, read_read_key,
};
pub(crate) use role::{FIELDS as ROLE_FIELDS, read as read_role};
pub(crate) use rules::{
    CERT_KIND, DELEGATION_KINDS, MAX_RECOVERY_KEYS, POLICY_KIND, check_expiry, check_operator,
    check_recovery_cap, check_sync, check_tenant, check_version, threshold_fits, vendor_operated,
};
pub(crate) use typed::{
    Typed, entries, key_line, key_lines, non_zero, objects, optional, optional_key, string_lists,
    strings,
};
