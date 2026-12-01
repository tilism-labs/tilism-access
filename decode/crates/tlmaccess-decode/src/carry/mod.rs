//! The carry: what a policy change that drops a key that signs records does to that key's records, ported from
//! `pkg/bundle`'s carry (carry.go, carryrun.go, carrycheck.go) so that a helper's check reaches Go's verdict on the same
//! input (revocation.md, "Removing a key that signs records"; signer.md, "The dropped keys' records").
//!
//! The module is pure: it does no I/O, reads no clock and signs nothing. A [`Held`] is a record of any of the 4 roles
//! with the keys that signed it, [`CarryChange`] is what a change drops, and a [`Judge`] says what a grants document or
//! the projection of a policy lets each role revoke and what a retire costs by it. [`plan()`] decides what the change
//! lists and carries, and [`check()`] holds a request's record pairs to that plan.

mod agents;
mod change;
mod check;
mod class;
mod judge;
mod plan;

use std::fmt;

use sha2::{Digest, Sha256};

pub use change::{CarryChange, DroppedKey, dropped_signing_keys};
pub(crate) use check::Target;
pub(crate) use check::bound;
pub use check::check;
pub(crate) use check::checked;
pub use judge::{Counted, Judge};
pub use plan::{
    CarryCase, CarryInput, CarryReason, CarryServer, DroppedRecord, RetireVerdict, Servers, Skip,
    Verdict, plan,
};

use crate::KeyLine;
use crate::names::hash_text;
use crate::revocation::{Fault, HeldRole, Record};

/// Why the carry refuses its input, with `pkg/bundle`'s message. Any fault refuses, and a caller reads no reason from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CarryFault {
    /// Input past a bound that a policy or a coordinator sets (Go's `ErrLimit`).
    Limit(&'static str),
    /// A change, a server or a pair that breaks a rule of the carry (Go's `ErrInvalid`).
    Invalid(&'static str),
    /// An entry that a role may not revoke, or input of another tenant or server (Go's `ErrScope`).
    Scope(&'static str),
    /// A tenant or server that is no name of its kind (Go's `ErrName`).
    Name(&'static str),
    /// A record held twice (Go's `ErrDuplicateID`).
    DuplicateId(&'static str),
}

impl fmt::Display for CarryFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Limit(why)
            | Self::Invalid(why)
            | Self::Scope(why)
            | Self::Name(why)
            | Self::DuplicateId(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for CarryFault {}

/// A record that the carry holds: its ID, what it says, and the keys whose signatures verified over its bytes in its
/// namespace, which the caller checked (Go's `Stored` once loaded).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Held {
    /// The SHA-256 of the record's bytes, as `sha256:` and 64 lower-case hexadecimal digits (revocation.md, "The record
    /// ID").
    pub id: String,
    pub record: Record<HeldRole>,
    /// The keys that signed it, in any order and with any repeats, which a [`Judge`] counts by its role's keys.
    pub signers: Vec<KeyLine>,
}

impl Held {
    /// Reads `message`, the exact bytes that `signers` signed in `namespace`, which may be any of the 4 namespaces of a
    /// record, by every rule that a record satisfies alone. The namespace fixes the role before the record is read
    /// (revocation.md:11), so a record whose `role` is another's is refused.
    ///
    /// # Errors
    ///
    /// A [`Fault`] with the corpus's reason: `Namespace` for a namespace that signs no record, `Invalid` for the role of
    /// another namespace, `Name` for a delegated role that is not `delegated:<id>`, and the rest as
    /// [`Record::parse`](crate::revocation::Record::parse) gives them.
    pub fn read(namespace: &str, message: &[u8], signers: Vec<KeyLine>) -> Result<Self, Fault> {
        Ok(Self {
            id: Self::id_of(message),
            record: Record::read_any(namespace, message)?,
            signers,
        })
    }

    /// Reads `message`, the bytes of a record that a retire names, which no key is known to have signed, so it holds
    /// no signers. `id` is `message`'s [`Held::id_of`], which the caller has taken to match the retire's ID before
    /// it reads anything.
    ///
    /// # Errors
    ///
    /// As [`Record::read_named`].
    pub(crate) fn named(id: String, message: &[u8]) -> Result<Self, Fault> {
        Ok(Self {
            id,
            record: Record::read_named(message)?,
            signers: Vec::new(),
        })
    }

    /// The ID of the record whose bytes are `message`: their SHA-256 (revocation.md, "The record ID").
    pub(crate) fn id_of(message: &[u8]) -> String {
        hash_text(&Sha256::digest(message))
    }
}
