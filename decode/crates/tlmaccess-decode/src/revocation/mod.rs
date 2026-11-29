//! The revocation records that the helper signs (revocation.md): the owner's, which the admin key signs in the namespace
//! `tlmaccess-revoke-owner` after the owner approves it, and the agent's, which the read key signs in
//! `tlmaccess-revoke-agent` with no prompt. The narrowing key and the delegates sign in the other 2 namespaces, which the
//! helper never signs in, so [`Record::parse`] refuses a message of those as another namespace. The carry, which holds
//! the records of a key that a change drops (`crate::carry`), reads all 4 by the same rules, as a [`HeldRole`] record.
//!
//! [`Record::parse`] reads the bytes with the canonical reader, with the schema of [`FIELDS`] and the caps of
//! [`Limits::REVOCATION`](crate::canonical::Limits::REVOCATION), and holds them to every rule of revocation.md that a
//! record satisfies alone (`read`), so a [`Record`] is one that every such rule accepts. It is not trusted: who signed it
//! is not decided here, and neither is whether the tenant or the entries are the stored policy's to revoke. Every refusal
//! is a [`Fault`] with the reason code that the shared corpus gives.
//!
//! What a role may revoke is the describer's (`describe`), which judges a record against the policy that this machine
//! last signed, because the helper has no grants document. An owner record is held off an admin key and a break-glass
//! key, and an agent record is held to exactly the entries of the `agent` row of revocation.md's table, since the read key
//! signs it with no prompt. Both are held to the stored policy's tenant.
//!
//! Admission and the rest are the host's: whether a record's signers are enough, the caps on the entries in force, the
//! clears and retires that act, how a host renders what is left, and every rule of "Expiry and the clock", which reads
//! the host's high-water mark. The helper never refuses a record for its times, and it does not read the record's `ts`
//! or its entries' `not_after` against its own clock, because an entry past its `not_after` stays valid in a record
//! (revocation.md, "Expiry and the clock", which counts it for 7 more days and keeps the record's ID while it is live).
//!
//! A refusal that Go reports with a different reason is a mismatch only when the spec names the reason. For a record that
//! breaks several rules, the reason is not part of the contract.

mod authority;
mod describe;
mod document;
mod read;
mod schema;

pub use document::{Entry, HeldRole, Record, Reference, Role, Shape};
pub use schema::FIELDS;

pub use crate::document::{Fault, Reason};

pub(crate) use describe::{
    Headlines, RETIRE_LEAD, Reach, Scope, describe_agent, describe_owner, describe_owner_ending,
    named_entry, read_owner, retire_sentence, who_and_what,
};
pub(crate) use document::Unsigned;

use crate::canonical::{self, Limits};
use document::Namespace;

impl Record {
    /// Reads `message`, the exact bytes that were signed in `namespace`, as a revocation record.
    ///
    /// The bytes are trusted only as far as their source is, and this reads them without deciding who signed them. The
    /// signer calls it on the message that it is about to sign, which nobody has signed yet, and a reader of a stored
    /// record has to verify the signature first. It reads only the namespaces of the owner and of an agent, so a record
    /// signed for another purpose is never read as one of these.
    ///
    /// # Errors
    ///
    /// A [`Fault`] with [`Reason::Namespace`] for another namespace, the reason of the canonical reader for a message
    /// that is not canonical or breaks the schema or a cap, and [`Reason::Name`], [`Reason::Key`] and
    /// [`Reason::Invalid`] for a rule. `SchemaMisuse` is a bug of this module and no record causes it.
    pub fn parse(namespace: &str, message: &[u8]) -> Result<Self, Fault> {
        let role = Role::of_namespace(namespace).ok_or_else(|| {
            Fault::new(
                Reason::Namespace,
                "a record is read in the namespace tlmaccess-revoke-owner or tlmaccess-revoke-agent only",
            )
        })?;
        Self::read(role, message)
    }

    /// Reads `message` as a record of `role`, which is signed in `role`'s namespace.
    pub(crate) fn read(role: Role, message: &[u8]) -> Result<Self, Fault> {
        read_in(Namespace::of_role(role), message).map(|record| record.with_role(role))
    }
}

impl Record<HeldRole> {
    /// Reads `message`, the exact bytes that were signed in `namespace`, as a record of any of the 4 namespaces, with
    /// every rule that [`Record::parse`] holds. It is the carry's reader, which holds records that it never signs, so
    /// no signing path calls it.
    ///
    /// # Errors
    ///
    /// As [`Record::parse`], with [`Reason::Namespace`] for a namespace that signs no record.
    pub(crate) fn read_any(namespace: &str, message: &[u8]) -> Result<Self, Fault> {
        let namespace = Namespace::of(namespace).ok_or_else(|| {
            Fault::new(
                Reason::Namespace,
                "a record is read in 1 of the 4 namespaces tlmaccess-revoke-owner, -narrowing, -agent and -delegated",
            )
        })?;
        read_in(namespace, message)
    }

    /// Reads `message`, the canonical bytes of a record that a retire names by its ID, with every rule that
    /// [`Record::parse`] holds. A named record comes with no namespace, so its namespace is the one that its own `role`
    /// names, and the reader then holds the `role` to that namespace as for any record. Nothing is trusted: the caller
    /// has held the bytes to the ID, and nobody has verified that anyone signed them.
    ///
    /// # Errors
    ///
    /// As [`Record::read_any`], with [`Reason::Invalid`] for a `role` that is none of the 4.
    pub(crate) fn read_named(message: &[u8]) -> Result<Self, Fault> {
        let object = read_object(message)?;
        let namespace = Namespace::of_written_role(object.string("role")?).ok_or_else(|| {
            Fault::invalid("the role is none of owner, narrowing, agent and delegated:<id>")
        })?;
        read::record(&object, namespace)
    }
}

/// The namespace called `namespace` when it is 1 of the 4 that sign a record, and `None` otherwise, for a framing that
/// tells a record's signatures apart before any record is read.
pub(crate) fn record_namespace(namespace: &str) -> Option<&'static str> {
    Namespace::of(namespace).map(Namespace::name)
}

/// Reads `message` with the canonical reader and types it as a record signed in `namespace`, which is the 1 reader of a
/// record's rules.
fn read_in(namespace: Namespace, message: &[u8]) -> Result<Record<HeldRole>, Fault> {
    read::record(&read_object(message)?, namespace)
}

/// Reads `message` with the canonical reader, the schema of [`FIELDS`] and the caps of [`Limits::REVOCATION`].
fn read_object(message: &[u8]) -> Result<canonical::Object, Fault> {
    Ok(canonical::read(message, &Limits::REVOCATION, &FIELDS)?)
}
