//! What a grants document differs in from the one it is described against: the kinds of change in the order that the owner
//! reads them, and the comparison that makes the report of them (`change::Report` holds the rows and the clauses).

use super::{accounts, agents, approvers, host_cert, keys, roles, root};
use crate::change::{Action, ChangeKind, Report as Changes, push_operator};
use crate::grants::{Doc, Entries};
use crate::text::Text;
use crate::utc::signed_moment;

/// The kinds of change, in the order that the owner reads them: the keys that sign for the tenant first, then the ways
/// into root, the approvers, the routine CA and the key that a host certificate certifies, and then the rest by kind.
/// The order is the derived one, so it is this list.
///
/// Each noun is at most 26 characters, so that the reason of a description holds the longest server name (`explain`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Kind {
    AdminKeys,
    /// The recovery keys, which are admin keys and are counted apart from them, so that a change that only moves a
    /// designation is not shown as a change of the admin keys, or as no change (policydoc.md, "Recovery keys").
    RecoveryKeys,
    Threshold,
    RootAccess,
    Approvers,
    RoutineCa,
    HostCertificate,
    ReadKeys,
    BreakGlass,
    CoordinatorKeys,
    Agents,
    Roles,
    Accounts,
    Expiry,
}

impl ChangeKind for Kind {
    fn noun(self) -> &'static str {
        match self {
            Self::AdminKeys => "the admin keys",
            Self::RecoveryKeys => "the recovery keys",
            Self::Threshold => "the admin threshold",
            Self::RootAccess => "root access",
            Self::Approvers => "the approvers",
            Self::RoutineCa => "the routine CA",
            Self::HostCertificate => "the host certificate",
            Self::ReadKeys => "the read keys",
            Self::BreakGlass => "the break-glass keys",
            Self::CoordinatorKeys => "the coordinator's keys",
            Self::Agents => "the agents",
            Self::Roles => "the roles",
            Self::Accounts => "the accounts",
            Self::Expiry => "the expiry",
        }
    }

    /// A key that comes in under any of the kinds of [`Kind::names_keys`] is named in the change sentence.
    fn names_added_keys(self) -> bool {
        self.names_keys()
    }

    /// A key that goes out is named under the same kinds, so that the owner reads who stops signing, minting or reading
    /// as well as who starts to.
    fn names_removed_keys(self) -> bool {
        self.names_keys()
    }
}

impl Kind {
    /// Whether the change sentence names the keys that come in and go out under this kind: the admin keys, the approvers,
    /// the routine CA, the host certificate, the read keys, the break-glass keys and the agents. Such a key can sign for
    /// the tenant, mint certificates, stand for the server's own key, read what the owner keeps, open the way back in
    /// after the owner locked it out or sign in as an agent. The sync keys and the narrowing key of the coordinator are
    /// in the details alone.
    fn names_keys(self) -> bool {
        matches!(
            self,
            Self::AdminKeys
                | Self::Approvers
                | Self::RoutineCa
                | Self::HostCertificate
                | Self::ReadKeys
                | Self::BreakGlass
                | Self::Agents
        )
    }
}

/// The rows and the notes of a grants comparison.
pub(super) type Report = Changes<Kind>;

impl Report {
    /// Compares `new` with `old`, or with nothing when no grants document is stored, which makes every item of `new` an
    /// addition.
    pub(super) fn between(old: Option<&Doc>, new: &Doc) -> Self {
        let nothing = nothing();
        let mut report = Self::default();
        if let Some(old) = old {
            push_operator(
                &mut report,
                Kind::RoutineCa,
                old.vendor_operated(),
                new.vendor_operated(),
            );
        }
        let old = old.unwrap_or(&nothing);
        keys::compare(&mut report, old, new);
        root::compare(&mut report, old, new);
        approvers::compare(&mut report, old, new);
        host_cert::compare(&mut report, old, new);
        agents::compare(&mut report, old, new);
        roles::compare(&mut report, old, new);
        accounts::compare(&mut report, old, new);
        expiry(&mut report, old.expires, new.expires);
        report.sorted()
    }
}

/// A row when the document's expiry moves. A comparison with nothing has none to move from, and the details always give
/// the expiry.
fn expiry(report: &mut Report, old: i64, new: i64) {
    if old != 0 && old != new {
        report.push(
            Kind::Expiry,
            Action::Changed,
            "expiry",
            Text::join([signed_moment(old), Text::fixed(" to "), signed_moment(new)]),
        );
    }
}

/// A document with nothing in it, which is what a grants document with no stored one is compared with. It is no document
/// that the reader accepts, and no part of it is shown.
fn nothing() -> Doc {
    Doc {
        tenant: String::new(),
        server: String::new(),
        version: 0,
        previous: None,
        expires: 0,
        confirm_by: None,
        admin_keys: Vec::new(),
        admin_threshold: 0,
        recovery_keys: Vec::new(),
        read_keys: Vec::new(),
        agents: Entries(Vec::new()),
        routine_ca: None,
        routine_ca_operator: None,
        narrowing_key: None,
        sync_keys: Vec::new(),
        routine_sync_hours: None,
        delegations: Entries(Vec::new()),
        accounts: Entries(Vec::new()),
        roles: Entries(Vec::new()),
        root_account: None,
        break_glass_account: None,
        break_glass: Vec::new(),
        host_cert: None,
        host_cert_keep: false,
    }
}
