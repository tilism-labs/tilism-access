//! The typed revocation record: what the object tables of revocation.md hold, once the reader has read it.
//!
//! The fields are public so that a consumer reads them directly, and every type is `#[non_exhaustive]`, so code outside
//! the crate can read a record and never build one. The only way to get a [`Record`] is [`Record::parse`]. An entry is
//! 1 of the 5 shapes of revocation.md, so a `not_after` can only sit on the 2 shapes that may carry it, and a consumer
//! never meets an entry that fits none. Key lines are parsed, so a consumer never parses one a second time.
//!
//! No type has `PartialEq`, because the spec defines the equality of keys by identity and of the rest by what a rule
//! compares, and a derived one would answer for neither.

use crate::KeyLine;
use crate::names::RevocationScope;

/// The role of the key that signs a record, which the namespace of its signature selects. The helper signs only these 2,
/// since the narrowing key and the delegates sign in the other 2 namespaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The admin keys sign it, 1 or a quorum.
    Owner,
    /// 1 of the owner's read keys signs it, with no touch.
    Agent,
}

impl Role {
    const ALL: [Self; 2] = [Self::Owner, Self::Agent];

    /// The `role` that a record of this kind writes.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Agent => "agent",
        }
    }

    /// The SSHSIG namespace that a record of this kind is signed in (sshsig.md), which names the signer's role.
    #[must_use]
    pub const fn namespace(self) -> &'static str {
        match self {
            Self::Owner => "tlmaccess-revoke-owner",
            Self::Agent => "tlmaccess-revoke-agent",
        }
    }

    /// The role whose records are signed in `namespace`, or `None` for a namespace that the helper never signs a
    /// record in.
    pub(super) fn of_namespace(namespace: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|role| role.namespace() == namespace)
    }
}

/// A revocation record.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Record {
    /// The role that the namespace names, which the record's own `role` has been checked to match.
    pub role: Role,
    /// The tenant the record is for.
    pub tenant: String,
    /// Where the record applies.
    pub scope: RevocationScope,
    /// A Unix time in seconds, which is for status and audit and which no rule reads.
    pub ts: u64,
    /// The entries that revoke access, in the order of the record.
    pub add: Vec<Entry>,
    /// The entries of earlier records that stop counting. Only an owner record has any.
    pub clear: Vec<Reference>,
    /// The IDs of the records that the host drops, entries and all. Only an owner record has any.
    pub retire: Vec<String>,
}

/// 1 entry of `add`: what it revokes, and where it was first added when it consolidates an earlier entry.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Entry {
    /// What the entry revokes.
    pub shape: Shape,
    /// The earlier entry that this one consolidates under a new key, or `None` for an original.
    pub of: Option<Reference>,
}

/// The 5 shapes of an entry (revocation.md, "The revocation entry object").
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Shape {
    /// A public key, and its FIDO twin, wherever the host uses them.
    Key(KeyLine),
    /// The certificate of 1 serial under a CA.
    Serial {
        ca: KeyLine,
        serial: u64,
        /// The certificate's own expiry as a Unix time in seconds, or `None` for an entry that stays until an owner
        /// clears it.
        not_after: Option<u64>,
    },
    /// Every certificate of 1 key ID under a CA.
    Id {
        ca: KeyLine,
        id: String,
        /// As for [`Shape::Serial`].
        not_after: Option<u64>,
    },
    /// Every line of a CA that names the principal, on every account.
    Principal { ca: KeyLine, principal: String },
    /// Every line of a CA that gives the principal 1 forced command, whatever its other options.
    Line {
        ca: KeyLine,
        principal: String,
        command: String,
    },
}

impl Shape {
    /// The CA that the entry is under, which every shape but a key has.
    #[must_use]
    pub const fn ca(&self) -> Option<&KeyLine> {
        match self {
            Self::Key(_) => None,
            Self::Serial { ca, .. }
            | Self::Id { ca, .. }
            | Self::Principal { ca, .. }
            | Self::Line { ca, .. } => Some(ca),
        }
    }

    /// The principal that a principal entry and a line entry name.
    #[must_use]
    pub fn principal(&self) -> Option<&str> {
        match self {
            Self::Principal { principal, .. } | Self::Line { principal, .. } => Some(principal),
            Self::Key(_) | Self::Serial { .. } | Self::Id { .. } => None,
        }
    }

    /// The certificate's own expiry, which only a serial entry and an ID entry may carry.
    #[must_use]
    pub const fn not_after(&self) -> Option<u64> {
        match self {
            Self::Serial { not_after, .. } | Self::Id { not_after, .. } => *not_after,
            Self::Key(_) | Self::Principal { .. } | Self::Line { .. } => None,
        }
    }
}

/// The position of 1 entry in 1 record, which `of` and `clear` name. It is checked for its form and not for whether the
/// record or the entry exists, because the target of a clear may arrive after the clear.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Reference {
    /// The ID of the record that holds the entry: `sha256:` and 64 lower-case hexadecimal digits.
    pub record: String,
    /// The position of the entry in that record's `add`, counting from 0, below 1,000.
    pub index: u64,
}
