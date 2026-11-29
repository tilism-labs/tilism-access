//! The typed revocation record: what the object tables of revocation.md hold, once the reader has read it.
//!
//! The fields are public so that a consumer reads them directly, and every type is `#[non_exhaustive]`, so code outside
//! the crate can read a record and never build one. The only ways to get a [`Record`] are [`Record::parse`], and for a
//! record of any of the 4 namespaces [`Held::read`](crate::carry::Held::read). An entry is
//! 1 of the 5 shapes of revocation.md, so a `not_after` can only sit on the 2 shapes that may carry it, and a consumer
//! never meets an entry that fits none. Key lines are parsed, so a consumer never parses one a second time.
//!
//! Only the 2 role enums, [`Role`] and [`HeldRole`], have `PartialEq`, which compares a role by what its record's `role`
//! names. No other type has it, because the spec defines the equality of keys by identity and of the rest by what a rule
//! compares, and a derived one would answer for neither.

use crate::KeyLine;
use crate::names::RevocationScope;
use crate::text::{Text, escape};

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
        Namespace::of_role(self).role_name()
    }

    /// The SSHSIG namespace that a record of this kind is signed in (sshsig.md), which names the signer's role.
    #[must_use]
    pub const fn namespace(self) -> &'static str {
        Namespace::of_role(self).name()
    }

    /// The role whose records are signed in `namespace`, or `None` for a namespace that the helper never signs a
    /// record in.
    pub(super) fn of_namespace(namespace: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|role| role.namespace() == namespace)
    }
}

/// The role of a record of any of the 4 namespaces, which the carry holds when a change drops a key that signs records
/// (revocation.md, "Removing a key that signs records"). The helper signs only the 2 of [`Role`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeldRole {
    /// The admin keys sign it.
    Owner,
    /// The narrowing key signs it.
    Narrowing,
    /// 1 of the owner's read keys signs it.
    Agent,
    /// 1 of the keys of the delegation with this ID signs it, which the record names as `delegated:<id>`.
    Delegated(String),
}

impl HeldRole {
    /// The role as a record's `role` field writes it: `owner`, `narrowing`, `agent` or `delegated:<id>`.
    pub(crate) fn written(&self) -> Text {
        match self {
            Self::Owner => Text::fixed(Namespace::Owner.role_name()),
            Self::Narrowing => Text::fixed(Namespace::Narrowing.role_name()),
            Self::Agent => Text::fixed(Namespace::Agent.role_name()),
            Self::Delegated(id) => {
                Text::join([Text::fixed(Namespace::Delegated.role_name()), escape(id)])
            }
        }
    }
}

/// The 4 namespaces of a record, each of which fixes the role of its signers before the record is read
/// (revocation.md:11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Namespace {
    Owner,
    Narrowing,
    Agent,
    Delegated,
}

impl Namespace {
    const ALL: [Self; 4] = [Self::Owner, Self::Narrowing, Self::Agent, Self::Delegated];

    pub(super) const fn of_role(role: Role) -> Self {
        match role {
            Role::Owner => Self::Owner,
            Role::Agent => Self::Agent,
        }
    }

    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::Owner => "tlmaccess-revoke-owner",
            Self::Narrowing => "tlmaccess-revoke-narrowing",
            Self::Agent => "tlmaccess-revoke-agent",
            Self::Delegated => "tlmaccess-revoke-delegated",
        }
    }

    /// The `role` that a record signed in this namespace writes, which for the delegated namespace is what starts it,
    /// before the delegation's ID.
    pub(super) const fn role_name(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Narrowing => "narrowing",
            Self::Agent => "agent",
            Self::Delegated => "delegated:",
        }
    }

    /// The namespace called `namespace`, or `None` for one that signs no record.
    pub(super) fn of(namespace: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|ns| ns.name() == namespace)
    }

    /// The namespace of a record that writes `role` as its `role`, or `None` for a role that no record writes. A
    /// delegated record writes `delegated:` and the delegation's ID, which the reader checks.
    pub(super) fn of_written_role(role: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|ns| match ns {
            Self::Delegated => role.starts_with(ns.role_name()),
            Self::Owner | Self::Narrowing | Self::Agent => role == ns.role_name(),
        })
    }
}

/// A revocation record, whose role is a [`Role`] when the helper reads it to sign and a [`HeldRole`] when the carry
/// holds it.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Record<R = Role> {
    /// The role that the namespace names, which the record's own `role` has been checked to match.
    pub role: R,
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

/// What a record holds that no owner device signs (revocation.md, "Describing a record").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unsigned {
    /// A `clear`, which has no effect from v0.2 ("Evolving the format").
    Clear,
    /// An entry with `of`, which has no effect from v0.2 either.
    Of,
    /// An `add` entry beside a `retire`. A record that holds a retire can't be retired ("Retires"), so its entries
    /// would stay in force for good.
    AddWithRetire,
}

impl<R> Record<R> {
    /// The first thing in the record that no owner device signs, which is the 1 rule that every path that shows a
    /// record before a key signs it, or holds one to the carry's pairs, applies, whatever the record's role.
    pub(crate) fn unsigned(&self) -> Option<Unsigned> {
        if !self.clear.is_empty() {
            Some(Unsigned::Clear)
        } else if self.add.iter().any(|entry| entry.of.is_some()) {
            Some(Unsigned::Of)
        } else if !self.add.is_empty() && !self.retire.is_empty() {
            Some(Unsigned::AddWithRetire)
        } else {
            None
        }
    }

    /// The record with `role` in place of its own, for a reader that has checked that the 2 name 1 role.
    pub(super) fn with_role<S>(self, role: S) -> Record<S> {
        Record {
            role,
            tenant: self.tenant,
            scope: self.scope,
            ts: self.ts,
            add: self.add,
            clear: self.clear,
            retire: self.retire,
        }
    }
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
