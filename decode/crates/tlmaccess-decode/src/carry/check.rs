//! Checks 1, 3, 4 and 5 of signer.md, "The dropped keys' records": the port of `pkg/bundle`'s `CheckCarry`
//! (carrycheck.go).

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use super::agents::check_agents;
use super::plan::{check_bounds, in_id_order};
use super::{CarryChange, CarryFault, CarryInput, DroppedRecord, Held, Servers, Verdict, plan};
use crate::names::RevocationScope;
use crate::revocation::{Record, Role, Shape, Unsigned};
use crate::{KeyLine, KeyType};

/// Holds `pairs`, the owner records that a `sign-publish` request asks the helper to sign, to the [`plan`] of `input`:
/// the change drops a key that signs records, every record of `input` is a listed record or one that a listed retire
/// names, both thresholds are 1 when there is a pair, and each pair is an owner record of the tenant
/// with `add` or `retire` and not both, whose every entry and retire a listed record carries on the pair's
/// scope. A tenant pair takes only an item of a tenant record that is carried at tenant scope, and a server pair an
/// item carried on that server (revocation.md, "What the owner's tool does", step 5). The last pair may instead be the
/// pair of the agents' removed keys, which it is only when it fails that rule and passes check 5. No pairs is a
/// pass.
///
/// # Errors
///
/// [`CarryFault::Limit`] for more pairs than a coordinator stores for the request's servers, read first, and then for
/// the plan's limits on servers, records and dropped keys, which come before `bound` reads each record. Then what
/// `bound` refuses, [`CarryFault::Scope`] for a pair of another tenant, [`CarryFault::Invalid`] for a record or a pair
/// that breaks a rule above, and what [`plan`] refuses. Any fault refuses, and a caller reads no reason from it.
pub fn check(input: &CarryInput<'_>, pairs: &[Record]) -> Result<(), CarryFault> {
    checked(input, pairs).map(drop)
}

/// What [`checked`] held the pairs to.
pub(crate) struct Checked<'a> {
    /// The listed records.
    pub(crate) plan: Vec<DroppedRecord<'a>>,
    /// The names of the agents that the last pair ends, in name order, when that pair is the pair of check 5 and not a
    /// pair that the plan carries.
    pub(crate) agents: Option<Vec<&'a str>>,
}

/// [`check()`], which gives the plan that it held the pairs to and the agents of the last pair, so that a caller that
/// describes them reads each once.
///
/// # Errors
///
/// What [`check()`] refuses.
pub(crate) fn checked<'a>(
    input: &CarryInput<'a>,
    pairs: &[Record],
) -> Result<Checked<'a>, CarryFault> {
    check_bounds(input.servers.len(), pairs.len())?;
    input.limits()?;
    bound(&input.change, input.records)?;
    let listed = plan(input)?;
    let mut carried: HashMap<Target, Holders> = HashMap::new();
    for record in &listed {
        let (add, retire) = (&record.held.record.add, &record.held.record.retire);
        let entries = add.iter().map(|entry| Target::of(&entry.shape));
        let retires = retire.iter().map(|id| Target::Retire(id));
        let verdicts = record
            .entries
            .iter()
            .chain(record.retires.iter().map(|r| &r.verdict));
        for (target, verdict) in entries.chain(retires).zip(verdicts) {
            carried
                .entry(target)
                .or_default()
                .items
                .push((record, verdict));
        }
    }
    if !names_every(listed.iter().map(|record| record.held), input.records) {
        return Err(CarryFault::Invalid(
            "an entry that is not listed nor a listed retire's target",
        ));
    }
    if !pairs.is_empty() && input.change.threshold_above_1() {
        return Err(CarryFault::Invalid(
            "a record pair at an admin_threshold above 1",
        ));
    }
    let tenant = input.change.tenant;
    let (earlier, last) = match pairs.split_last() {
        Some((last, earlier)) => (earlier, Some(last)),
        None => (pairs, None),
    };
    earlier
        .iter()
        .try_for_each(|pair| check_pair(&carried, tenant, pair))?;
    let agents = last
        .map(|pair| check_last(&carried, input, pair))
        .transpose()?
        .flatten();
    drop(carried);
    Ok(Checked {
        plan: listed,
        agents,
    })
}

/// Refuses `records` that check 3 refuses whatever their plan says, before the plan and without it: what the plan
/// refuses of the change and of the records alone, and a record that no dropped key of its own role signed and that
/// no retire of such a record names. The records that the plan lists are among the signed ones, so it refuses only
/// what check 3 refuses, and it bounds the plan by what a dropped key signed: without it, entries that no key signed,
/// each naming a listed record in hundreds of retires, would cost the plan a count of every such retire on each of up
/// to 8,192 servers before check 3 refused them.
///
/// It reads each record's signers and retires once and checks no signature. Run on the keys that a record's
/// signatures claim, which hold every key whose signature can verify, it refuses at least what it refuses on the
/// verified ones, so a caller may run it before any signature is checked.
///
/// What it leaves is the plan's cost over records that a dropped key did sign, which only that key's holder or a
/// store of its records can send, and which grows with the servers that judge them. The plan judges a record's entries
/// by class, so 16 MiB of listed records with as many entries as a record holds took 1.2 s on 8,192 servers in a
/// release build on 1 thread, and a retire costs its target's classes once for each document and nothing on a server
/// when the request lacks its target (`sign_publish`'s `sign` has the table).
///
/// # Errors
///
/// What [`CarryChange`]'s check refuses, [`CarryFault::Scope`] for a record of another tenant,
/// [`CarryFault::DuplicateId`] for a record held twice, and [`CarryFault::Invalid`] for a record that the rule above
/// refuses.
pub(crate) fn bound(change: &CarryChange<'_>, records: &[Held]) -> Result<(), CarryFault> {
    change.check()?;
    in_id_order(records, change.tenant)?;
    let signed = records.iter().filter(|held| change.signed_by_dropped(held));
    if names_every(signed, records) {
        Ok(())
    } else {
        Err(CarryFault::Invalid(
            "an entry that no dropped key of its role signed and that no retire of such a record names",
        ))
    }
}

/// Whether each of `records` is 1 of `holders` or a record that a retire of 1 of them names, which reads each holder's
/// retires once.
fn names_every<'h>(holders: impl Iterator<Item = &'h Held>, records: &[Held]) -> bool {
    let named: HashSet<&str> = holders
        .flat_map(|holder| holder.record.retire.iter().chain([&holder.id]))
        .map(String::as_str)
        .collect();
    records.iter().all(|held| named.contains(held.id.as_str()))
}

/// A key line by what [`KeyLine::line`] writes, its type, wire form and comment, so it compares by text as in Go.
type Line<'e> = (KeyType, &'e [u8], Option<&'e str>);

/// What a pair names an item by: an entry by every field, as Go's `Target`, and a retire by its target. A
/// describer that tells which items the pairs keep matches them by it, as the check does.
#[derive(PartialEq, Eq, Hash)]
pub(crate) enum Target<'e> {
    Key(Line<'e>),
    Serial(Line<'e>, u64, Option<u64>),
    Id(Line<'e>, &'e str, Option<u64>),
    Principal(Line<'e>, &'e str),
    Line(Line<'e>, &'e str, &'e str),
    Retire(&'e str),
}

impl<'e> Target<'e> {
    pub(crate) fn of(shape: &'e Shape) -> Self {
        let line = |key: &'e KeyLine| (key.key_type(), key.wire(), key.comment());
        match shape {
            Shape::Key(key) => Self::Key(line(key)),
            Shape::Serial {
                ca,
                serial,
                not_after,
            } => Self::Serial(line(ca), *serial, *not_after),
            Shape::Id { ca, id, not_after } => Self::Id(line(ca), id, *not_after),
            Shape::Principal { ca, principal } => Self::Principal(line(ca), principal),
            Shape::Line {
                ca,
                principal,
                command,
            } => Self::Line(line(ca), principal, command),
        }
    }
}

/// An entry or a retire of a listed record, with its verdict.
type Item<'p, 'a> = (&'p DroppedRecord<'a>, &'p Verdict<'a>);

/// The listed items that 1 [`Target`] names, and where they are carried, which the first pair that names the target
/// reads, so the pairs cost the items that they name once, however many pairs name them.
#[derive(Default)]
struct Holders<'p, 'a> {
    items: Vec<Item<'p, 'a>>,
    reach: OnceCell<Reach<'a>>,
}

/// Where the listed records carry 1 target: whether a tenant record carries it on its whole scope, and each server that
/// 1 of them carries it on.
struct Reach<'a> {
    tenant: bool,
    servers: HashSet<&'a str>,
}

impl<'a> Reach<'a> {
    /// The reach of `items`, which reads a server list once for each run of items that share it. A record's items that
    /// are carried on the same servers share 1 list and sit side by side, so the retires of 1 tenant target that a
    /// record holds cost 1 read of its servers, and any other list is 1 that the plan built for that item alone.
    fn of(items: &[Item<'_, 'a>]) -> Self {
        let mut tenant = false;
        let mut servers = HashSet::new();
        let mut last: Option<&Servers<'a>> = None;
        for (record, verdict) in items.iter().filter(|(_, verdict)| verdict.carried()) {
            tenant |= record.held.record.scope == RevocationScope::Tenant
                && record.covers_scope(&verdict.carry_on);
            if !last.is_some_and(|read| Arc::ptr_eq(read, &verdict.carry_on)) {
                servers.extend(verdict.carry_on.iter().copied());
                last = Some(&verdict.carry_on);
            }
        }
        Self { tenant, servers }
    }

    fn carries(&self, scope: &RevocationScope) -> bool {
        match scope {
            RevocationScope::Tenant => self.tenant,
            RevocationScope::Server(name) => self.servers.contains(name.as_str()),
        }
    }
}

const ADD_AND_RETIRE: &str = "a record pair with add and retire, which a carry never packs";

/// Refuses a pair that is no owner record of `tenant`, which every pair that check 4 or check 5 passes is.
pub(super) fn owned_by(tenant: &str, pair: &Record) -> Result<(), CarryFault> {
    if pair.tenant != tenant {
        Err(CarryFault::Scope("a record pair of another tenant"))
    } else if pair.role != Role::Owner {
        Err(CarryFault::Invalid("a record pair that is not the owner's"))
    } else {
        Ok(())
    }
}

/// Holds the last pair to check 4 or, when that refuses it, to check 5 (signer.md, "The dropped keys' records"). It
/// gives the names of the agents that the pair ends when it is the pair of check 5 and `None` when check 4 passes it,
/// and it is refused for check 4's fault when it fails both, which is the fault that every other pair gets.
fn check_last<'a>(
    carried: &HashMap<Target, Holders>,
    input: &CarryInput<'a>,
    pair: &Record,
) -> Result<Option<Vec<&'a str>>, CarryFault> {
    match check_pair(carried, input.change.tenant, pair) {
        Ok(()) => Ok(None),
        Err(fault) => check_agents(input, pair).map(Some).map_err(|_| fault),
    }
}

/// Holds 1 pair to checks 3 and 4. A retire of a target that the request lacks is never carried, so `fits` refuses it.
fn check_pair(
    carried: &HashMap<Target, Holders>,
    tenant: &str,
    pair: &Record,
) -> Result<(), CarryFault> {
    owned_by(tenant, pair)?;
    if let Some(unsigned) = pair.unsigned() {
        return Err(CarryFault::Invalid(match unsigned {
            Unsigned::AddWithRetire => ADD_AND_RETIRE,
        }));
    }
    let entries = pair.add.iter().map(|entry| Target::of(&entry.shape));
    let mut items = entries.chain(pair.retire.iter().map(|id| Target::Retire(id)));
    items.try_for_each(|target| fits(carried.get(&target), &pair.scope))
}

/// Refuses an entry or a retire that none of its listed holders carries on `scope`: a tenant pair needs a tenant
/// record that keeps its scope, and a server pair the item carried on that server.
fn fits(holders: Option<&Holders>, scope: &RevocationScope) -> Result<(), CarryFault> {
    let holders = holders.ok_or(CarryFault::Invalid("an item that no listed record holds"))?;
    let reach = holders.reach.get_or_init(|| Reach::of(&holders.items));
    reach
        .carries(scope)
        .then_some(())
        .ok_or(CarryFault::Invalid(
            "an item that no listed record carries there",
        ))
}
