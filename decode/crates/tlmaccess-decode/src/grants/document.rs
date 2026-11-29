//! The typed grants document: what the object tables of bundle.md hold, once the reader has read it.
//!
//! The fields are public so that a consumer reads them directly, and every type is `#[non_exhaustive]`, so code outside
//! the crate can read a document and never build one. The only way to get a [`Grants`](super::Grants), which hands out a
//! `&Doc`, is [`Grants::parse`](super::Grants::parse). An optional field that the document left out is `None`, an empty
//! list or an empty [`Entries`], as the format gives an absent field and an empty one the 1 meaning. Key lines are
//! parsed, so a consumer never parses one a second time.
//!
//! No type has `PartialEq`, because the spec defines the equality of keys by identity and of the rest by what a rule
//! compares, and a derived one would answer for neither.

use crate::KeyLine;
use crate::document::{CERT_KIND, POLICY_KIND, vendor_operated};
use crate::host_cert::HostCert;
use crate::names::ROUTINE;

pub use crate::document::{Entries, Role};

/// A grants document.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Doc {
    /// The tenant the document is for.
    pub tenant: String,
    /// The server the document is for.
    pub server: String,
    /// The position in the chain.
    pub version: u64,
    /// The hash of the document this one follows.
    pub previous: Option<String>,
    /// The Unix time after which a host drops the routine and delegated access that this document grants.
    pub expires: i64,
    /// The Unix time by which the owner confirms the change on each host that arms it, or the host reverts it (bundle.md,
    /// "The confirm window"), or `None` for a document with no owner's window. Only an owner document has it.
    pub confirm_by: Option<i64>,
    /// The keys that sign owner grants documents.
    pub admin_keys: Vec<KeyLine>,
    /// How many distinct admin keys must sign an owner document.
    pub admin_threshold: u64,
    /// The admin keys that the owner designated as recovery keys, each 1 of `admin_keys` in the same encoding.
    pub recovery_keys: Vec<KeyLine>,
    /// The owner's read keys.
    pub read_keys: Vec<KeyLine>,
    /// The owner's agents, by agent name.
    pub agents: Entries<Agent>,
    /// The key whose certificates the routine principals and the routine bounded lines trust.
    pub routine_ca: Option<KeyLine>,
    /// Who holds the private half of the routine CA: `customer`, or `None` for the vendor.
    pub routine_ca_operator: Option<String>,
    /// The key that signs the coordinator's narrowing revocations.
    pub narrowing_key: Option<KeyLine>,
    /// The coordinator's keys for the sync proof.
    pub sync_keys: Vec<KeyLine>,
    /// How many hours a host keeps routine access without a verified sync, or `None` for never dropping it.
    pub routine_sync_hours: Option<u64>,
    /// The delegates, by delegation ID.
    pub delegations: Entries<Delegation>,
    /// The accounts on the server and who may log in to each, by account name.
    pub accounts: Entries<Account>,
    /// The access roles, by role name.
    pub roles: Entries<Role>,
    /// The 1 account that root access goes through on a host that does not let root log in.
    pub root_account: Option<String>,
    /// The owner's own account that carries the emergency keys on a host that has a root account.
    pub break_glass_account: Option<String>,
    /// The emergency keys that the owner keeps offline.
    pub break_glass: Vec<KeyLine>,
    /// The server's host certificate.
    pub host_cert: Option<HostCert>,
    /// Whether the host keeps serving the host certificate it has.
    pub host_cert_keep: bool,
}

impl Doc {
    /// Whether the vendor holds the private half of the routine CA, which is what an absent operator means.
    pub(super) fn vendor_operated(&self) -> bool {
        vendor_operated(self.routine_ca_operator.as_deref())
    }
}

/// An identity that acts for the owner, with the keys it signs in with.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Agent {
    /// The keys the agent signs in with.
    pub keys: Vec<KeyLine>,
}

/// Who may log in to 1 account on the server.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Account {
    /// The principals that an admin certificate may name.
    pub admin_principals: Vec<String>,
    /// The principals that a routine certificate may name.
    pub routine_principals: Vec<String>,
    /// The bounded lines.
    pub bounded: Vec<BoundedLine>,
    /// The principals that a delegate added, by the ID of the delegation that added them.
    pub delegated: Entries<Vec<String>>,
}

impl Account {
    /// Whether the account has a bounded line that trusts the routine CA.
    pub(super) fn has_routine_line(&self) -> bool {
        self.bounded.iter().any(|line| line.ca == ROUTINE)
    }

    /// Whether a routine certificate or a routine bounded line can log in to the account, which is what a vendor-run
    /// routine CA may not do on an account that reaches root.
    pub(super) fn trusts_routine_ca(&self) -> bool {
        !self.routine_principals.is_empty() || self.has_routine_line()
    }
}

/// A bounded line: a CA trusted for exactly 1 principal, with options that hold even if the CA is compromised.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct BoundedLine {
    /// Which CA the line trusts: `routine`, or the ID of a delegation that signs certificates.
    pub ca: String,
    /// The 1 principal the line accepts.
    pub principal: String,
    /// The command sshd forces for the line, or `None` when the line forces none.
    pub command: Option<String>,
    /// The addresses the line accepts a login from, or `None` for any address.
    pub from: Option<String>,
}

/// A delegate: keys that sign delegated documents, or certificates, within a scope.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Delegation {
    /// The delegate's keys.
    pub keys: Vec<KeyLine>,
    /// How many of the keys must sign a delegated document.
    pub quorum: u64,
    /// The Unix time at which the delegation lapses.
    pub expires: i64,
    /// What the delegate may do.
    pub scope: Scope,
}

/// What a delegate may do.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Scope {
    /// The servers the delegate covers.
    pub hosts: Vec<String>,
    /// What the delegate may sign: `cert` and `policy`.
    pub kinds: Vec<String>,
    /// The accounts the delegate may touch.
    pub accounts: Vec<String>,
}

impl Scope {
    /// Whether the delegate may sign certificates as a CA on bounded lines that name its delegation.
    pub(super) fn signs_certificates(&self) -> bool {
        self.kinds.iter().any(|kind| kind == CERT_KIND)
    }

    /// Whether the delegate may sign delegated grants documents.
    pub(crate) fn signs_documents(&self) -> bool {
        self.kinds.iter().any(|kind| kind == POLICY_KIND)
    }
}
