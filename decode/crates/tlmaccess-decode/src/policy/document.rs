//! The typed policy document: what the object tables of policydoc.md hold, once the reader has read it.
//!
//! The fields are public so that a consumer reads them directly, and every type is `#[non_exhaustive]`, so code outside
//! the crate can read a document and never build one. The only way to get a [`Policy`](super::Policy), which hands out
//! a `&Doc`, is [`Policy::parse`](super::Policy::parse). An optional field that the document left out is `None`, an
//! empty list or an empty [`Entries`], as the format gives an absent field and an empty one the 1 meaning. Key lines are
//! parsed, so a consumer never parses one a second time.
//!
//! No type has `PartialEq`, because the spec defines the equality of keys by identity and of the rest by what a rule
//! compares, and a derived one would answer for neither.

use super::limits::MAX_TTL;
use super::targets::Target;
use crate::KeyLine;
use crate::document::vendor_operated;
pub use crate::document::{AdminKey, Entries, ReadKey, Role};
use crate::names::{OWNER, ROOT_ACCOUNT, split_target};

/// The only value of an approval grant's `approval`.
pub(super) const APPROVAL_REQUIRED: &str = "required";

/// A policy document.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Doc {
    /// The tenant the document is for.
    pub tenant: String,
    /// The position in the chain.
    pub version: u64,
    /// The hash of the document this one follows.
    pub previous: Option<String>,
    /// The Unix time after which no service accepts the document.
    pub expires: i64,
    /// The keys that sign policy documents.
    pub admin_keys: Vec<AdminKey>,
    /// How many distinct admin keys must sign a change that can take over a server.
    pub admin_threshold: u64,
    /// The owner's read keys, 1 for each device.
    pub read_keys: Vec<ReadKey>,
    /// The key whose certificates the routine grants trust.
    pub routine_ca: Option<KeyLine>,
    /// Who holds the private half of the routine CA: `customer`, or `None` for the vendor.
    pub routine_ca_operator: Option<String>,
    /// The machine that runs a customer's routine CA.
    pub ca_host: Option<CaHost>,
    /// The key that signs the coordinator's narrowing revocations.
    pub narrowing_key: Option<KeyLine>,
    /// The coordinator's keys for the sync proof.
    pub sync_keys: Vec<KeyLine>,
    /// How many hours a host keeps routine access without a verified sync, or `None` for never dropping it.
    pub routine_sync_hours: Option<u64>,
    /// The emergency keys the owner keeps offline.
    pub break_glass: Vec<KeyLine>,
    /// The host keys that no device trusts for any server, plain or in a host certificate.
    pub revoked_host_keys: Vec<KeyLine>,
    /// The servers, by host name.
    pub hosts: Entries<Host>,
    /// The owner's agents, by agent name.
    pub agents: Entries<Agent>,
    /// The roles a routine grant may name, by role name.
    pub roles: Entries<Role>,
    /// Who may get what, where.
    pub grants: Vec<Grant>,
    /// The delegates, by delegation ID.
    pub delegations: Entries<Delegation>,
    /// Where the coordinator, the routine CA and the console are, and what pins the first 2 services' certificates.
    pub services: Option<Services>,
}

impl Doc {
    /// Whether the vendor holds the private half of the routine CA, which is what an absent operator means.
    pub(super) fn vendor_operated(&self) -> bool {
        vendor_operated(self.routine_ca_operator.as_deref())
    }

    /// The admin keys' lines, in the document's order, which are the keys that a signature of this policy's chain is
    /// verified against.
    pub(crate) fn admin_key_lines(&self) -> Vec<KeyLine> {
        self.admin_keys
            .iter()
            .map(|admin| admin.key.clone())
            .collect()
    }

    /// The key of every key field, which are the fields of rule 2 of "Rules a document satisfies on its own"
    /// (policydoc.md) that the rules hold to it, in that rule's order.
    pub fn keys(&self) -> impl Iterator<Item = &KeyLine> {
        let single = [
            self.routine_ca.as_ref(),
            self.ca_host.as_ref().map(|host| &host.relay_key),
            self.narrowing_key.as_ref(),
        ];
        let agents = self.agents.members().map(|(_, agent)| &agent.key);
        let delegations = self
            .delegations
            .members()
            .flat_map(|(_, delegation)| &delegation.keys);
        self.admin_keys
            .iter()
            .map(|admin| &admin.key)
            .chain(self.read_keys.iter().map(|read| &read.key))
            .chain(single.into_iter().flatten())
            .chain(&self.sync_keys)
            .chain(&self.break_glass)
            .chain(&self.revoked_host_keys)
            .chain(agents)
            .chain(delegations)
    }

    /// The recovery keys, which are the admin keys of kind `recovery` (policydoc.md, "Recovery keys").
    pub(crate) fn recovery_keys(&self) -> impl Iterator<Item = &KeyLine> {
        self.admin_keys
            .iter()
            .filter(|admin| admin.is_recovery())
            .map(|admin| &admin.key)
    }

    /// The console's origin, which is absent when the document has no services or its services name no console.
    pub(crate) fn console_url(&self) -> Option<&str> {
        self.services.as_ref()?.console_url.as_deref()
    }

    /// The admin key that is `key` by wire encoding, which is how a verifier trusts them, so the FIDO twin of an admin
    /// key is not 1 (policydoc.md, "The chain and the quorum"). It is the 1 comparison that holds this device's own key
    /// to a policy.
    pub(crate) fn admin_key(&self, key: &KeyLine) -> Option<&AdminKey> {
        self.admin_keys
            .iter()
            .find(|admin| admin.key.wire() == key.wire())
    }

    /// Whether `key` is 1 of the admin keys, by [`Doc::admin_key`].
    pub(crate) fn has_admin_key(&self, key: &KeyLine) -> bool {
        self.admin_key(key).is_some()
    }

    /// Whether 1 of `targets`, the `on` of a grant or the `hosts` of a scope, covers the server called `name`. A server
    /// that the document does not have is covered by no target.
    pub(crate) fn covers(&self, targets: &[String], name: &str) -> bool {
        self.hosts
            .get(name)
            .is_some_and(|host| targets.iter().any(|on| Target::of(on).covers(name, host)))
    }

    /// The role called `name` as `host` has it: the host's own version, which replaces the global role whole, or else
    /// the global role. A name that no global role has gives none, since a host's role only replaces a global one
    /// (policydoc.md, "What a delegate may sign").
    pub(crate) fn role_on<'a>(&'a self, host: &'a Host, name: &str) -> Option<&'a Role> {
        let global = self.roles.get(name)?;
        Some(host.roles.get(name).unwrap_or(global))
    }
}

/// The machine that runs a customer's routine CA, and the key it signs relay polls with.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct CaHost {
    /// The machine that runs the routine CA.
    pub name: String,
    /// The key the machine signs relay polls with.
    pub relay_key: KeyLine,
}

/// A server, as the owner's device needs it to compile the server's grants document and to reach it.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Host {
    /// The other names the server answers to.
    pub names: Vec<String>,
    /// The addresses the server answers to.
    pub addrs: Vec<String>,
    /// The ssh port, or `None` for 22.
    pub port: Option<u64>,
    /// The labels that a grant or a scope can name as `tag:` and the label.
    pub tags: Vec<String>,
    /// The ssh destination, written `user@host`.
    pub target: Option<String>,
    /// The tool's strict-checking switch for this server.
    pub strict: bool,
    /// Whether the tool runs its commands on the server through sudo.
    pub sudo: bool,
    /// The account that root access goes through on a server that does not let root log in.
    pub root_account: Option<String>,
    /// The roles that replace a global role's groups and sudo lists on this server.
    pub roles: Entries<Role>,
}

impl Host {
    /// The user that the target names, cut where [`split_target`] cuts it. Text outside the target grammar names no user.
    pub(super) fn target_user(&self) -> Option<&str> {
        split_target(self.target.as_deref()?).map(|(user, _)| user)
    }

    /// The owner's own account on a host that has a root account, which is where recovery logs in and so carries the
    /// emergency keys. A host that lets root log in has none.
    pub(crate) fn owner_account(&self) -> Option<&str> {
        self.root_account.as_ref().and(self.target_user())
    }

    /// Whether nobody can log in to this server as `account`: root cannot where the host has a `root_account`, so a grant
    /// for root there opens no line, and root access goes through the `root_account` instead.
    pub(crate) fn bars_login_as(&self, account: &str) -> bool {
        account == ROOT_ACCOUNT && self.root_account.is_some()
    }
}

/// An identity of the owner's that signs in with a key.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Agent {
    /// The key the agent signs in with.
    pub key: KeyLine,
    /// The addresses the agent's certificates are limited to.
    pub from: Option<String>,
}

/// What `who` may get as `as` on `on`. Which of the 4 kinds of grant it is follows from the fields it writes.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Grant {
    /// `owner`, or the name of an agent.
    pub who: String,
    /// The role, the account, or `root` for an envelope grant: the `as` field.
    pub as_name: String,
    /// The servers the grant covers: `*`, the key of a host, or `tag:` and a tag.
    pub on: String,
    /// The longest certificate lifetime in seconds.
    pub ttl_s: Option<u64>,
    /// The command a routine grant's certificate is forced to.
    pub command: Option<String>,
    /// `required` on an approval grant.
    pub approval: Option<String>,
    /// The longest approved certificate in seconds.
    pub max_s: Option<u64>,
    /// Whether this marks an envelope grant.
    pub envelope: bool,
    /// The commands an envelope grant allows.
    pub commands: Vec<String>,
}

/// Which of the 4 kinds a grant is, by the first of these that its fields say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GrantKind {
    Owner,
    Approval,
    Envelope,
    Routine,
}

impl Grant {
    pub(super) fn kind(&self) -> GrantKind {
        if self.who == OWNER {
            GrantKind::Owner
        } else if self.approval.as_deref() == Some(APPROVAL_REQUIRED) {
            GrantKind::Approval
        } else if self.envelope {
            GrantKind::Envelope
        } else {
            GrantKind::Routine
        }
    }
}

/// A delegate: keys that sign within a scope until a time.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Delegation {
    /// The delegate's keys.
    pub keys: Vec<KeyLine>,
    /// How many of the keys must sign a delegated grants document.
    pub quorum: u64,
    /// The Unix time at which the delegation lapses.
    pub expires: i64,
    /// What the delegate may sign.
    pub scope: Scope,
    /// The host of the document that holds the delegation's 1 key and signs certificates for itself alone, or `None`
    /// when no host holds the delegation.
    pub host: Option<String>,
}

/// What a delegate may sign.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Scope {
    /// The servers the delegate may sign for.
    pub hosts: Vec<String>,
    /// What the delegate may sign: `cert` and `policy`.
    pub kinds: Vec<String>,
    /// The accounts a certificate may be for.
    pub accounts: Vec<String>,
    /// The agents a certificate may be for.
    pub agents: Vec<String>,
    /// The forced commands a certificate may carry.
    pub commands: Vec<String>,
    /// The longest certificate in seconds.
    pub max_ttl_s: Option<u64>,
}

impl Scope {
    /// The longest certificate in seconds that the delegate may sign, which is 86,400 when the document leaves
    /// `max_ttl_s` out or writes 0 (policydoc.md, rule 13 and the lookup's check 8).
    pub(crate) fn longest_certificate_s(&self) -> u64 {
        self.max_ttl_s.unwrap_or(MAX_TTL)
    }
}

/// Where the coordinator, the routine CA and the console are. The coordinator or the routine CA is present when the
/// document writes any of its 3 fields.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Services {
    /// The coordinator.
    pub coordinator: Option<Service>,
    /// The routine CA.
    pub ca: Option<Service>,
    /// The console's origin, which a device only opens in the browser and so pins nothing.
    pub console_url: Option<String>,
}

/// 1 service. Each field is `None` when the document leaves it out.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Service {
    /// The service's origin.
    pub url: Option<String>,
    /// What pins the service's certificate.
    pub pin: Option<String>,
    /// The PEM text of the root that a `ca-sha256:` pin names.
    pub root: Option<String>,
}
