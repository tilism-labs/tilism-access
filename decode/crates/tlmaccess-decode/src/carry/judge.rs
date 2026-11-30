//! What a grants document, or the projection of a policy, lets each role revoke and what a retire costs by it: the port
//! of the rules of `pkg/bundle` (admit.go:510-802, revoke.go:45-88, digest.go:163-224, walk.go:76-155).
//!
//! A CA, a role's signer and a key of a delegation are matched by wire form, because a verifier and sshd trust
//! a key and a CA by their encoding. A key entry is matched to an admin, break-glass or agent key by identity, because
//! a revoked key takes its FIDO twin with it, and so is the CA of an entry that is judged for whether it touches admin
//! access, because a host's revoked set keeps a CA by its digests alone and its skips match the CA by its secret
//! (revocation.md, "What the active entries take away").

use std::collections::{HashMap, HashSet};

use super::class::{Classes, Universe};
use super::{CarryFault, Held};
use crate::document::CERT_KIND;
use crate::names::RevocationScope;
use crate::revocation::{Entry, HeldRole, Record, Shape};
use crate::{KeyIdentity, KeyLine, grants, policy};

/// What a CA key is by the document, matched by wire form. A key that the document does not hold as a CA
/// has no class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CaClass<'a> {
    Routine,
    /// An admin key, which signs admin certificates.
    Admin,
    /// A key of the delegation with this ID, which signs certificates.
    Delegate(&'a str),
}

/// How [`Judge::counted`] reads a held record by 1 document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counted {
    /// The distinct keys of the record's role in the document among the keys that signed it.
    pub signers: usize,
    /// Whether it is an owner record that those signatures do not support, whose retires never act.
    pub refused: bool,
}

/// The sets of 1 document that the rules of "What each role may revoke" and "Retires" read (revocation.md), built once
/// so that each entry is judged by lookup.
///
/// [`Judge::of_policy`] is the projection of a policy of pkg/policydoc/tenantrecord.go, which holds no
/// account, so no principal touches admin access by it (revocation.md, "Admission by the policy"). The describer of
/// `sign --message-stdin` judges a record by the stored policy in `revocation/authority.rs` instead, which reads the
/// policy's root accounts, because it tells the owner what a host on that policy needs. The 2 stay apart because the
/// carry has to reach `pkg/bundle`'s verdicts on the same input.
#[derive(Debug)]
pub struct Judge<'a> {
    tenant: &'a str,
    /// The server of a grants document, and `None` for a policy, whose walk reaches only records of tenant scope.
    server: Option<&'a str>,
    threshold: usize,
    routine: Option<&'a [u8]>,
    admins: HashSet<&'a [u8]>,
    narrowing: Option<&'a [u8]>,
    read_keys: HashSet<&'a [u8]>,
    admin_ids: HashSet<&'a KeyIdentity>,
    break_glass_ids: HashSet<&'a KeyIdentity>,
    agent_ids: HashSet<&'a KeyIdentity>,
    agent_names: HashSet<&'a str>,
    /// The delegations that sign certificates, which alone may revoke, by ID.
    delegations: HashMap<&'a str, HashSet<&'a [u8]>>,
    /// The ID of the delegation that holds each key of the delegations that sign certificates.
    delegate_cas: HashMap<&'a [u8], &'a str>,
    admin_principals: HashSet<&'a str>,
    root_account: Option<&'a str>,
    break_glass_account: Option<&'a str>,
}

/// The fields that a policy and a grants document both hold, as [`Judge::new`] reads them.
struct Fields<'a> {
    tenant: &'a str,
    server: Option<&'a str>,
    threshold: u64,
    admin_keys: Vec<&'a KeyLine>,
    read_keys: Vec<&'a KeyLine>,
    routine_ca: Option<&'a KeyLine>,
    narrowing_key: Option<&'a KeyLine>,
    break_glass: &'a [KeyLine],
    /// Each agent's name and keys.
    agents: Vec<(&'a str, &'a [KeyLine])>,
    /// Each delegation's ID, keys and kinds.
    delegations: Vec<(&'a str, &'a [KeyLine], &'a [String])>,
}

impl<'a> Judge<'a> {
    /// The judge of the projection of `doc` that `pkg/policydoc`'s `roleKeys` builds: the tenant, the admin keys and
    /// threshold, the read keys, the routine CA, the narrowing key, the break-glass keys, each agent's key and each
    /// delegation's keys and kinds. It reads no host, so no root account and no admin principal.
    #[must_use]
    pub fn of_policy(doc: &'a policy::Doc) -> Self {
        Self::new(&Fields {
            tenant: &doc.tenant,
            server: None,
            threshold: doc.admin_threshold,
            admin_keys: doc.admin_keys.iter().map(|admin| &admin.key).collect(),
            read_keys: doc.read_keys.iter().map(|read| &read.key).collect(),
            routine_ca: doc.routine_ca.as_ref(),
            narrowing_key: doc.narrowing_key.as_ref(),
            break_glass: &doc.break_glass,
            agents: doc
                .agents
                .members()
                .map(|(name, agent)| (name, std::slice::from_ref(&agent.key)))
                .collect(),
            delegations: doc
                .delegations
                .members()
                .map(|(id, delegation)| (id, &*delegation.keys, &*delegation.scope.kinds))
                .collect(),
        })
    }

    /// The judge of a grants document, which also reads its accounts' admin principals, its root account and its
    /// break-glass account, so a principal entry on any of them touches admin access.
    #[must_use]
    pub fn of_grants(doc: &'a grants::Doc) -> Self {
        let mut judge = Self::new(&Fields {
            tenant: &doc.tenant,
            server: Some(&doc.server),
            threshold: doc.admin_threshold,
            admin_keys: doc.admin_keys.iter().collect(),
            read_keys: doc.read_keys.iter().collect(),
            routine_ca: doc.routine_ca.as_ref(),
            narrowing_key: doc.narrowing_key.as_ref(),
            break_glass: &doc.break_glass,
            agents: doc
                .agents
                .members()
                .map(|(name, agent)| (name, &*agent.keys))
                .collect(),
            delegations: doc
                .delegations
                .members()
                .map(|(id, delegation)| (id, &*delegation.keys, &*delegation.scope.kinds))
                .collect(),
        });
        judge.admin_principals = doc
            .accounts
            .members()
            .flat_map(|(_, account)| account.admin_principals.iter().map(String::as_str))
            .collect();
        judge.root_account = doc.root_account.as_deref();
        judge.break_glass_account = doc.break_glass_account.as_deref();
        judge
    }

    fn new(fields: &Fields<'a>) -> Self {
        let certifying: Vec<(&str, &[KeyLine])> = fields
            .delegations
            .iter()
            .filter(|(_, _, kinds)| kinds.iter().any(|kind| kind == CERT_KIND))
            .map(|(id, lines, _)| (*id, *lines))
            .collect();
        Self {
            tenant: fields.tenant,
            server: fields.server,
            // At least 1, as the price and the quorum read it (revoke.go:62), where the check of a record's signers
            // reads it raw, which differs only at 0, and no parsed document and no input of `plan` holds 0
            // (carry.go:302).
            threshold: usize::try_from(fields.threshold)
                .unwrap_or(usize::MAX)
                .max(1),
            routine: fields.routine_ca.map(KeyLine::wire),
            admins: fields.admin_keys.iter().map(|key| key.wire()).collect(),
            narrowing: fields.narrowing_key.map(KeyLine::wire),
            read_keys: fields.read_keys.iter().map(|key| key.wire()).collect(),
            admin_ids: fields.admin_keys.iter().map(|key| key.identity()).collect(),
            break_glass_ids: fields.break_glass.iter().map(KeyLine::identity).collect(),
            agent_ids: fields
                .agents
                .iter()
                .flat_map(|(_, lines)| lines.iter().map(KeyLine::identity))
                .collect(),
            agent_names: fields.agents.iter().map(|(name, _)| *name).collect(),
            // In document order, so that a key of 2 delegations is the later one's, as a map filled in that order
            // gives.
            delegate_cas: certifying
                .iter()
                .flat_map(|(id, lines)| lines.iter().map(|line| (line.wire(), *id)))
                .collect(),
            delegations: certifying
                .iter()
                .map(|(id, lines)| (*id, lines.iter().map(KeyLine::wire).collect()))
                .collect(),
            admin_principals: HashSet::new(),
            root_account: None,
            break_glass_account: None,
        }
    }

    /// Whether `key` may sign a record of `role` by the document: an admin key, the narrowing key, a read key, or a key
    /// of the delegation, which has to sign certificates.
    fn is_role_key(&self, role: &HeldRole, key: &[u8]) -> bool {
        match role {
            HeldRole::Owner => self.admins.contains(key),
            HeldRole::Narrowing => self.narrowing == Some(key),
            HeldRole::Agent => self.read_keys.contains(key),
            HeldRole::Delegated(id) => self
                .delegations
                .get(id.as_str())
                .is_some_and(|keys| keys.contains(key)),
        }
    }

    /// The class of the CA of a certificate entry, by the first of the routine CA, an admin key and a delegation's key.
    fn class(&self, shape: &Shape) -> Option<CaClass<'a>> {
        let wire = shape.ca()?.wire();
        if self.routine == Some(wire) {
            Some(CaClass::Routine)
        } else if self.admins.contains(wire) {
            Some(CaClass::Admin)
        } else {
            self.delegate_cas.get(wire).copied().map(CaClass::Delegate)
        }
    }

    /// Whether a key entry names an admin or a break-glass key, which only a grants document under quorum removes.
    fn names_admin_key(&self, shape: &Shape) -> bool {
        matches!(shape, Shape::Key(key)
            if self.admin_ids.contains(key.identity()) || self.break_glass_ids.contains(key.identity()))
    }

    /// Whether a certificate entry reaches admin access: its CA is an admin key by identity, as render's skips match it,
    /// or its principal reaches admin access ([`Judge::admin_access`]). Admission, a retire's price and the skips read
    /// this 1 rule (admit.go, `scope.touchesAdmin` and `scope.skip`).
    fn touches_admin(&self, shape: &Shape) -> bool {
        shape
            .ca()
            .is_some_and(|ca| self.admin_ids.contains(ca.identity()))
            || self.admin_access(shape)
    }

    /// Whether the principal of an entry is an admin principal, or one of the root account or the break-glass account.
    fn admin_access(&self, shape: &Shape) -> bool {
        shape.principal().is_some_and(|principal| {
            let account = principal
                .split_once('@')
                .map_or(principal, |(account, _)| account);
            self.admin_principals.contains(principal)
                || [self.root_account, self.break_glass_account].contains(&Some(account))
        })
    }

    /// Holds 1 entry to what `role` may revoke by the document (revocation.md, "What each role may revoke"), and gives
    /// how many admin keys it needs: the threshold for an owner entry that touches admin access, and 1 otherwise.
    ///
    /// # Errors
    ///
    /// [`CarryFault::Scope`] for an entry that the role may not revoke.
    pub fn check(&self, role: &HeldRole, shape: &Shape) -> Result<usize, CarryFault> {
        let class = self.class(shape);
        match role {
            HeldRole::Owner => self.check_owner(shape, class),
            HeldRole::Narrowing => match shape {
                _ if class != Some(CaClass::Routine) => Err(CarryFault::Scope(
                    "the narrowing key revokes certificates and lines of the routine CA only",
                )),
                Shape::Serial {
                    not_after: None, ..
                } => Err(CarryFault::Scope(
                    "a narrowing serial entry carries its certificate's expiry",
                )),
                _ => Ok(1),
            },
            HeldRole::Agent if self.agent_may(shape, class) => Ok(1),
            HeldRole::Agent => Err(CarryFault::Scope(
                "a read key revokes an agent's own key and the certificate IDs of that agent only",
            )),
            HeldRole::Delegated(id) => match shape {
                Shape::Serial { .. } | Shape::Id { .. }
                    if class == Some(CaClass::Delegate(id.as_str())) =>
                {
                    Ok(1)
                }
                _ => Err(CarryFault::Scope(
                    "a delegate revokes serials and IDs under its own CA only",
                )),
            },
        }
    }

    fn check_owner(&self, shape: &Shape, class: Option<CaClass<'a>>) -> Result<usize, CarryFault> {
        match shape {
            Shape::Key(_) if self.names_admin_key(shape) => Err(CarryFault::Scope(
                "an admin or break-glass key, which only a grants document under quorum removes",
            )),
            Shape::Key(_) => Ok(1),
            _ if class.is_none() => Err(CarryFault::Scope(
                "a CA that the grants document does not hold",
            )),
            // A bounded line names the routine CA or a delegation, never an admin key, so the entry would revoke nothing.
            Shape::Line { .. } if class == Some(CaClass::Admin) => Err(CarryFault::Scope(
                "a line of an admin CA, which has no bounded line",
            )),
            _ if self.touches_admin(shape) => Ok(self.threshold),
            _ => Ok(1),
        }
    }

    /// The rule of the entries that a read key may revoke: the key of an agent of the document, or an ID that is an
    /// agent's name under the routine CA or a delegation's CA, so a read key never reaches an admin CA.
    fn agent_may(&self, shape: &Shape, class: Option<CaClass<'a>>) -> bool {
        match shape {
            Shape::Key(key) => self.agent_ids.contains(key.identity()),
            Shape::Id { id, .. } => {
                self.agent_names.contains(id.as_str())
                    && matches!(class, Some(CaClass::Routine | CaClass::Delegate(_)))
            }
            _ => false,
        }
    }

    /// How many admin keys an entry needs by the document, whatever its role: the threshold for an admin or break-glass
    /// key and for a certificate entry that touches admin access, and 1 for the rest. A retire of the entry's record
    /// pays the most of these.
    #[must_use]
    pub fn need(&self, shape: &Shape) -> usize {
        let admin = match shape {
            Shape::Key(_) => self.names_admin_key(shape),
            _ => self.touches_admin(shape),
        };
        if admin { self.threshold } else { 1 }
    }

    /// Whether render skips an entry of a record of `role` with `signers` signatures for revoking admin access that it
    /// has no quorum for: a key that is an admin or break-glass key, which no record revokes, or a
    /// certificate entry that touches admin access, unless an owner record has the threshold.
    #[must_use]
    pub fn now_admin(&self, role: &HeldRole, signers: usize, shape: &Shape) -> bool {
        match shape {
            Shape::Key(_) => self.names_admin_key(shape),
            _ => {
                self.touches_admin(shape)
                    && !(*role == HeldRole::Owner && signers >= self.threshold)
            }
        }
    }

    /// Whether `signers` signatures support `held`'s record, whose entries have `classes`: its role may revoke every
    /// entry, and it has the signatures that its most demanding entry needs. Only an owner
    /// record's verdict reads it, since another role's entries each need 1.
    pub(super) fn holds_in(&self, held: &Held, classes: &Classes<'_>, signers: usize) -> bool {
        self.holds_shapes(&held.record.role, classes.shapes.iter().copied(), signers)
    }

    /// [`Judge::holds_in`] of a record of `role` whose entries are `shapes`, 1 of each class or all of them.
    fn holds_shapes<'s>(
        &self,
        role: &HeldRole,
        shapes: impl IntoIterator<Item = &'s Shape>,
        signers: usize,
    ) -> bool {
        shapes
            .into_iter()
            .try_fold(1, |need, shape| {
                self.check(role, shape).map(|own| need.max(own))
            })
            .is_ok_and(|need| signers >= need)
    }

    /// `held` as a walk of the document reads it: its signers are the distinct keys of its role in the document, and an
    /// owner record that they do not support is refused.
    #[must_use]
    pub fn counted(&self, held: &Held) -> Counted {
        self.counted_shapes(held, shapes(&held.record.add))
    }

    /// [`Judge::counted`] of `held` by 1 entry of each class of its entries.
    pub(super) fn counted_in(&self, held: &Held, classes: &Classes<'_>) -> Counted {
        self.counted_shapes(held, classes.shapes.iter().copied())
    }

    fn counted_shapes<'s>(
        &self,
        held: &Held,
        shapes: impl IntoIterator<Item = &'s Shape>,
    ) -> Counted {
        let role = &held.record.role;
        let signers = held
            .signers
            .iter()
            .map(KeyLine::wire)
            .filter(|wire| self.is_role_key(role, wire))
            .collect::<HashSet<_>>()
            .len();
        Counted {
            signers,
            refused: *role == HeldRole::Owner && !self.holds_shapes(role, shapes, signers),
        }
    }

    /// What a retire of `target` costs by the document: the most that any of its entries needs, and at least 1
    /// (revocation.md, "Retires").
    #[must_use]
    pub(super) fn price(&self, target: &Record<HeldRole>) -> usize {
        most_needed(shapes(&target.add), |shape| self.need(shape))
    }

    /// [`Judge::price`] of a target whose entries have `classes`.
    pub(super) fn price_in(&self, classes: &Classes<'_>) -> usize {
        most_needed(classes.shapes.iter().copied(), |shape| self.need(shape))
    }

    /// Whether a retire with `named` signatures retires `target`, whose entries have `classes`.
    pub(super) fn retired_by(&self, target: &Held, classes: &Classes<'_>, named: usize) -> bool {
        self.pays(named, &target.record, || self.price_in(classes))
    }

    /// Whether a retire in a record that the document counted as `retirer` ends `target` wherever it applies: the
    /// record is supported, and its signatures pay the target's price.
    pub(super) fn retires(&self, retirer: Counted, target: &Held, classes: &Classes<'_>) -> bool {
        !retirer.refused && self.retired_by(target, classes, retirer.signers)
    }

    /// Whether a retire with `named` signatures retires `target`: the target holds no retire,
    /// and `named` pays its `price`. No price is above the threshold, so `price` is read only when `named` is below it.
    fn pays(&self, named: usize, target: &Record<HeldRole>, price: impl FnOnce() -> usize) -> bool {
        named > 0 && target.retire.is_empty() && (named >= self.threshold || named >= price())
    }

    /// Adds to `universe` every value of an entry that this judge reads in a set, so that [`Classes`] built by the
    /// universe of a run's judges are what this judge reads alike.
    pub(super) fn widen(&self, universe: &mut Universe<'a>) {
        let cas = self.admins.iter().chain(self.delegate_cas.keys());
        universe.cas.extend(self.routine.iter().chain(cas).copied());
        let keys = self.admin_ids.iter().chain(&self.break_glass_ids);
        universe.keys.extend(keys.chain(&self.agent_ids).copied());
        universe
            .principals
            .extend(self.admin_principals.iter().copied());
        let accounts = self.root_account.iter().chain(&self.break_glass_account);
        universe.accounts.extend(accounts.copied());
        universe.ids.extend(self.agent_names.iter().copied());
    }

    /// The threshold that an entry on admin access needs, at least 1, which is the most that [`Judge::need`] gives.
    pub(super) const fn threshold(&self) -> usize {
        self.threshold
    }

    /// The IDs of the records of `held` that a retire ends on the document's server, as render's walk decides:
    /// each record that applies there is counted, and 1 is retired when the most signatures of a supported retire that
    /// names it pay its price. A record or a retire that does not apply there takes no part, and
    /// neither does a retire of a record that `held` lacks. By a policy's judge, which has no server, only tenant
    /// records take part, so the carry asks it only of a grants judge and judges a server with no document by a retire
    /// alone (carryrun.go:357-362).
    #[must_use]
    pub fn retired_ids<'h>(&self, held: &'h [Held]) -> HashSet<&'h str> {
        let by_id: HashMap<&str, &Held> =
            held.iter().map(|held| (held.id.as_str(), held)).collect();
        let at: HashMap<&str, usize> = held
            .iter()
            .enumerate()
            .map(|(at, held)| (held.id.as_str(), at))
            .collect();
        let named = Retirer::all(held.iter(), &by_id)
            .into_iter()
            .map(|retirer| Named::of(&retirer, |target| at.get(target.id.as_str()).copied()))
            .collect::<Vec<_>>();
        let walk = Walk {
            counted: &|held| self.counted(held),
            price: &|target| self.price(&target.record),
        };
        let retired = self.retired_among(&named, held.len(), &walk);
        retired.into_iter().map(|at| held[at].id.as_str()).collect()
    }

    /// The positions, among `count`, of the targets of `named` that [`Judge::retired_ids`] holds, each record read by
    /// `walk`. It reads each retirer and each target once, keeps nothing by ID, and keeps no target that the caller
    /// left out of `named`.
    pub(super) fn retired_among<'h>(
        &self,
        named: &[Named<'h>],
        count: usize,
        walk: &Walk<'_, 'h>,
    ) -> Vec<usize> {
        let mut most = vec![0; count];
        let mut reached = Vec::new();
        let applying = named
            .iter()
            .filter(|retirer| !retirer.targets.is_empty() && self.applies(&retirer.held.record));
        for retirer in applying {
            let counted = (walk.counted)(retirer.held);
            // A retire with no signature retires nothing, so it is as if it named nothing.
            if counted.refused || counted.signers == 0 {
                continue;
            }
            for &(at, target) in &retirer.targets {
                if most[at] == 0 {
                    reached.push((at, target));
                }
                most[at] = most[at].max(counted.signers);
            }
        }
        reached
            .into_iter()
            .filter(|&(at, target)| {
                self.applies(&target.record)
                    && self.pays(most[at], &target.record, || (walk.price)(target))
            })
            .map(|(at, _)| at)
            .collect()
    }

    /// Whether `record` reaches the document's server ([`applies_to`]).
    fn applies(&self, record: &Record<HeldRole>) -> bool {
        applies_to(record, self.tenant, self.server)
    }
}

/// The shapes of `entries`.
fn shapes(entries: &[Entry]) -> impl Iterator<Item = &Shape> {
    entries.iter().map(|entry| &entry.shape)
}

/// The most that any of `shapes` needs by `need`, and at least 1.
pub(super) fn most_needed<'s>(
    shapes: impl IntoIterator<Item = &'s Shape>,
    need: impl Fn(&Shape) -> usize,
) -> usize {
    shapes.into_iter().map(need).fold(1, usize::max)
}

/// How [`Judge::retired_among`] reads a record: what a retirer's signatures count for, and what a target costs.
pub(super) struct Walk<'w, 'h> {
    pub(super) counted: &'w dyn Fn(&'h Held) -> Counted,
    pub(super) price: &'w dyn Fn(&'h Held) -> usize,
}

/// A [`Retirer`] with only the targets that a caller asks about, each with its position in the caller's numbering.
pub(super) struct Named<'h> {
    pub(super) held: &'h Held,
    pub(super) targets: Vec<(usize, &'h Held)>,
}

impl<'h> Named<'h> {
    /// `retirer` with each target that `at` numbers.
    pub(super) fn of(retirer: &Retirer<'h>, at: impl Fn(&Held) -> Option<usize>) -> Self {
        let targets = retirer.targets.iter();
        Self {
            held: retirer.held,
            targets: targets
                .filter_map(|&target| Some((at(target)?, target)))
                .collect(),
        }
    }
}

/// A record whose retires name records that the caller holds, with each of those once, in the order that its retires
/// first name them.
pub(super) struct Retirer<'h> {
    pub(super) held: &'h Held,
    pub(super) targets: Vec<&'h Held>,
}

impl<'h> Retirer<'h> {
    /// Each of `records` whose retires name a record of `by_id`, in the order of `records`. A retire of a record that
    /// `by_id` lacks is dropped here, so it costs nothing on any server, and a retire that repeats a target costs it once.
    pub(super) fn all(
        records: impl Iterator<Item = &'h Held>,
        by_id: &HashMap<&str, &'h Held>,
    ) -> Vec<Self> {
        records
            .filter_map(|held| {
                let mut seen = HashSet::new();
                let named = held
                    .record
                    .retire
                    .iter()
                    .filter(|id| seen.insert(id.as_str()));
                let targets: Vec<&Held> = named
                    .filter_map(|id| by_id.get(id.as_str()).copied())
                    .collect();
                (!targets.is_empty()).then_some(Self { held, targets })
            })
            .collect()
    }
}

/// Whether `record` reaches `server` of `tenant`, or with no server the tenant's policy: it names the tenant, and its
/// scope is the tenant or that server (the 1 rule of which records reach a server).
pub(super) fn applies_to(record: &Record<HeldRole>, tenant: &str, server: Option<&str>) -> bool {
    record.tenant == tenant
        && match &record.scope {
            RevocationScope::Tenant => true,
            RevocationScope::Server(name) => Some(name.as_str()) == server,
        }
}
