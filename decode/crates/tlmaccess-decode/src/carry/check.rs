//! Checks 1, 3 and 4 of signer.md, "The dropped keys' records": the port of `pkg/bundle`'s `CheckCarry`
//! (carrycheck.go).

use std::collections::{HashMap, HashSet};

use super::plan::check_bounds;
use super::{CarryFault, CarryInput, DroppedRecord, Verdict, plan};
use crate::names::RevocationScope;
use crate::revocation::{Record, Role, Shape};
use crate::{KeyLine, KeyType};

/// Holds `pairs`, the owner records that a `sign-publish` request asks the helper to sign, to the [`plan`] of `input`:
/// the change drops a key that signs records, every record of `input` is a listed record or one that a listed retire
/// names, both thresholds are 1 when there is a pair, and each pair is an owner record of the tenant with no `clear`
/// and no `of`, with `add` or `retire` and not both, whose every entry and retire a listed record carries on the pair's
/// scope. A tenant pair takes only an item of a tenant record that is carried at tenant scope, and a server pair an
/// item carried on that server (revocation.md, "What the owner's tool does", step 5). No pairs is a pass.
///
/// # Errors
///
/// [`CarryFault::Limit`] for more pairs than a coordinator stores for the request's servers, read first,
/// [`CarryFault::Scope`] for a pair of another tenant, [`CarryFault::Invalid`] for a record or a pair that breaks a
/// rule above, and what [`plan`] refuses. Any fault refuses, and a caller reads no reason from it.
pub fn check(input: &CarryInput<'_>, pairs: &[Record]) -> Result<(), CarryFault> {
    check_bounds(input.servers.len(), pairs.len())?;
    let listed = plan(input)?;
    let mut named = HashSet::new();
    let mut carried: HashMap<Target, Vec<Item>> = HashMap::new();
    for record in &listed {
        let (add, retire) = (&record.held.record.add, &record.held.record.retire);
        named.extend(retire.iter().chain([&record.held.id]).map(String::as_str));
        let entries = add.iter().map(|entry| Target::of(&entry.shape));
        let retires = retire.iter().map(|id| Target::Retire(id));
        let verdicts = record
            .entries
            .iter()
            .chain(record.retires.iter().map(|r| &r.verdict));
        for (target, verdict) in entries.chain(retires).zip(verdicts) {
            carried.entry(target).or_default().push((record, verdict));
        }
    }
    if input
        .records
        .iter()
        .any(|held| !named.contains(held.id.as_str()))
    {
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
    pairs
        .iter()
        .try_for_each(|pair| check_pair(&carried, tenant, pair))
}

/// A key line by what [`KeyLine::line`] writes, its type, wire form and comment, so it compares by text as in Go.
type Line<'e> = (KeyType, &'e [u8], Option<&'e str>);

/// What a pair names an item by: an entry by every field but `of`, as Go's `Target`, and a retire by its target.
#[derive(PartialEq, Eq, Hash)]
enum Target<'e> {
    Key(Line<'e>),
    Serial(Line<'e>, u64, Option<u64>),
    Id(Line<'e>, &'e str, Option<u64>),
    Principal(Line<'e>, &'e str),
    Line(Line<'e>, &'e str, &'e str),
    Retire(&'e str),
}

impl<'e> Target<'e> {
    fn of(shape: &'e Shape) -> Self {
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

/// Holds 1 pair to checks 3 and 4. A retire of a target that the request lacks is never carried, so `fits` refuses it.
fn check_pair(
    carried: &HashMap<Target, Vec<Item>>,
    tenant: &str,
    pair: &Record,
) -> Result<(), CarryFault> {
    let fault = if pair.tenant != tenant {
        CarryFault::Scope("a record pair of another tenant")
    } else if pair.role != Role::Owner {
        CarryFault::Invalid("a record pair that is not the owner's")
    } else if !pair.clear.is_empty() || pair.add.iter().any(|entry| entry.of.is_some()) {
        CarryFault::Invalid("a record pair with clear or of, which no writer writes")
    } else if !pair.add.is_empty() && !pair.retire.is_empty() {
        CarryFault::Invalid("a record pair with add and retire, which a carry never packs")
    } else {
        let entries = pair.add.iter().map(|entry| Target::of(&entry.shape));
        let mut items = entries.chain(pair.retire.iter().map(|id| Target::Retire(id)));
        return items.try_for_each(|target| fits(carried.get(&target), &pair.scope));
    };
    Err(fault)
}

/// Refuses an entry or a retire that none of its listed holders carries on `scope`: a tenant pair needs a tenant
/// record that keeps its scope, and a server pair the item carried on that server.
fn fits(holders: Option<&Vec<Item>>, scope: &RevocationScope) -> Result<(), CarryFault> {
    let holders = holders.ok_or(CarryFault::Invalid("an item that no listed record holds"))?;
    let fits = |(record, verdict): &Item| {
        verdict.carried()
            && match scope {
                RevocationScope::Tenant => {
                    record.held.record.scope == RevocationScope::Tenant
                        && record.covers_scope(&verdict.carry_on)
                }
                RevocationScope::Server(name) => verdict.carry_on.contains(&name.as_str()),
            }
    };
    let carried = holders.iter().any(fits);
    carried.then_some(()).ok_or(CarryFault::Invalid(
        "an item that no listed record carries there",
    ))
}
