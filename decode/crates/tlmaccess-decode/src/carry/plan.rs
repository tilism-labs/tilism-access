//! What a change that drops a key that signs records lists, and what of it the owner's records sign again: the port of
//! the carry planner of `pkg/bundle` (carry.go, carryrun.go) with its clock at zero, as a helper leaves it
//! (revocation.md, "What the owner's tool does", step 2), so no record is spent and every entry counts.

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::ptr;
use std::sync::Arc;

use super::class::{Classes, Universe};
use super::judge::{Named, Retirer, Walk, applies_to, most_needed};
use super::{CarryChange, CarryFault, Counted, Held, Judge};
use crate::grants;
use crate::names::{RevocationScope, check_server_name};
use crate::revocation::{HeldRole, Shape};

/// The most servers that a change names: head's and next's 4,096 each, when it replaces every host.
const MAX_CARRY_SERVERS: usize = 2 * 4096;
/// The most records that a coordinator stores for 1 server (revocation.md, "What is stored").
const SERVER_RECORDS: usize = 200_000;
/// The most keys that a change drops: 16 admin keys, 16 read keys and the narrowing key.
const MAX_DROPPED: usize = 2 * 16 + 1;

/// 1 server of the tenant, as the carry knows it.
#[derive(Clone, Copy, Debug)]
pub struct CarryServer<'a> {
    pub name: &'a str,
    pub in_head: bool,
    pub in_next: bool,
    /// The server's grants document of head, or `None` when the caller holds none or head lacks the server.
    pub head: Option<&'a grants::Doc>,
    /// The server's bundle under next, or for a helper the base of a server of both that the request has none for.
    pub next: Option<&'a grants::Doc>,
    /// Whether `next` is a bundle that the request carries and not a base. Only the pair of the agents that a change
    /// drops reads it (signer.md, "The dropped keys' records", check 5), which needs a bundle for every server of next.
    pub bundled: bool,
}

/// Everything that [`plan`] reads, with no clock.
#[derive(Debug)]
pub struct CarryInput<'a> {
    pub change: CarryChange<'a>,
    /// Every record of the tenant that the caller holds, each with the keys whose signatures verified over its bytes.
    pub records: &'a [Held],
    pub servers: Vec<CarryServer<'a>>,
}

/// Which case of revocation.md, "The 2 cases", a listed record is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarryCase {
    /// No key of the record's role in next signed it.
    NoSigner,
    /// Keys of its role in next signed it, but fewer than an entry or a retire's target needs by next.
    BelowNeed,
}

/// Why an entry or a retire is not carried. A server that a reason names is the first judged server in name order, 1
/// that step 1 skips included, where the item does not pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarryReason<'a> {
    /// An `admin_threshold` above 1 in head or in next, which holds whatever else is true.
    Threshold,
    /// A retire whose target the caller holds no record of.
    TargetNotServed,
    /// An item with no judged server of its scope where step 1 leaves its record in.
    NoJudgedServer,
    /// An item that did not act under head on the server.
    DidNotAct(&'a str),
    /// An entry that render would skip by next's document on the server, with its own role and 1 signature.
    RenderSkips(&'a str),
    /// An entry that the owner's row of "What each role may revoke" refuses by next's document on the server.
    OwnerRow(&'a str),
}

/// Servers in name order that verdicts share. A clone copies a pointer, so the verdicts of a record that name the same
/// servers hold 1 list between them, and a plan's size grows with its records and items, not with items times servers.
pub type Servers<'a> = Arc<[&'a str]>;

/// What the carry decides of 1 entry or 1 retire of a listed record. It has no default, because an empty
/// one would read as carried, where the zero verdict of the Go code reads as not carried: every verdict is built with
/// its reason.
///
/// Its server sets are shared. Every verdict of a record that is carried, or acted on every server that it could
/// have, holds its record's list, and only 1 that acted on some of those servers holds a list of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Verdict<'a> {
    /// The judged servers, in name order, where it acted under head and step 1 leaves its record in.
    pub acted_on: Servers<'a>,
    /// The servers, in name order, where it is carried: every judged server of its scope, and for a retire that its
    /// target applies to, where step 1 leaves its record in. It is empty when it is not carried.
    pub carry_on: Servers<'a>,
    /// Why it is not carried, and `None` when it is.
    pub reason: Option<CarryReason<'a>>,
}

impl Verdict<'_> {
    /// Whether the owner's records sign it again, on the servers of `carry_on`.
    #[must_use]
    pub const fn carried(&self) -> bool {
        self.reason.is_none()
    }
}

/// The [`Verdict`] on 1 retire, and whether the caller holds its target.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RetireVerdict<'a> {
    pub verdict: Verdict<'a>,
    pub served: bool,
}

/// A judged server where step 1 leaves a record out because a retire ended it there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Skip<'a> {
    pub server: &'a str,
    /// The record that holds the retire on a server that only next holds, and `None` where head's walk decides.
    pub by: Option<&'a str>,
}

/// 1 record that the change lists, with a verdict for each of its entries and retires, by position.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct DroppedRecord<'a> {
    pub held: &'a Held,
    pub case: CarryCase,
    /// The servers of next in the record's scope that the carry judges, and those it cannot, in name order.
    pub judged: Vec<&'a str>,
    pub unjudged: Vec<&'a str>,
    pub skipped: Vec<Skip<'a>>,
    pub entries: Vec<Verdict<'a>>,
    pub retires: Vec<RetireVerdict<'a>>,
}

impl DroppedRecord<'_> {
    /// Whether `servers`, an item's `carry_on`, are every server of next in the scope, so the item keeps the scope.
    #[must_use]
    pub fn covers_scope(&self, servers: &[&str]) -> bool {
        servers.len() == self.judged.len() + self.unjudged.len()
    }
}

/// The records that the change of `input` lists, in ascending ID order, with their case and whether each entry and
/// retire is carried and where, by the rules of the Go carry planner (carry.go:200-237) with no clock, so the owner's
/// tool and a helper's check 4 agree. The bounds are read first, and input that shows nothing to carry lists none.
///
/// # Errors
///
/// [`CarryFault::Limit`] past a bound, and for input that no caller could build: what [`CarryChange`] refuses, a
/// server that is misnamed (`Name`), named twice, of neither policy or with a document of a policy that lacks it
/// (`Invalid`), a document or a record of another tenant or server (`Scope`), and a record held twice (`DuplicateId`).
pub fn plan<'a>(input: &CarryInput<'a>) -> Result<Vec<DroppedRecord<'a>>, CarryFault> {
    input.check()?;
    Ok(Run::new(input)?.plan())
}

/// Refuses more servers than 2 policies hold, and more records, or pairs, than a coordinator stores for that many
/// servers and at least 1, since the spec caps only each server's total.
pub(super) fn check_bounds(servers: usize, records: usize) -> Result<(), CarryFault> {
    if servers > MAX_CARRY_SERVERS {
        Err(CarryFault::Limit("more servers than 2 policies hold"))
    } else if records > servers.max(1).saturating_mul(SERVER_RECORDS) {
        Err(CarryFault::Limit("more records than the servers' total"))
    } else {
        Ok(())
    }
}

/// `records` in ascending ID order, when each is of `tenant` and none is held twice.
///
/// # Errors
///
/// [`CarryFault::Scope`] for a record of another tenant, and [`CarryFault::DuplicateId`] for a record held twice.
pub(super) fn in_id_order<'h>(
    records: &'h [Held],
    tenant: &str,
) -> Result<Vec<&'h Held>, CarryFault> {
    if records.iter().any(|held| held.record.tenant != tenant) {
        return Err(CarryFault::Scope("a record of another tenant"));
    }
    let mut records: Vec<&Held> = records.iter().collect();
    records.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    if records.windows(2).any(|pair| pair[0].id == pair[1].id) {
        return Err(CarryFault::DuplicateId("a record held twice"));
    }
    Ok(records)
}

impl CarryInput<'_> {
    /// Refuses input past the limits that cost nothing to read: more servers than 2 policies hold, more records than
    /// they store, and more dropped keys than a policy holds.
    pub(super) fn limits(&self) -> Result<(), CarryFault> {
        check_bounds(self.servers.len(), self.records.len())?;
        if self.change.dropped.len() > MAX_DROPPED {
            return Err(CarryFault::Limit("more dropped keys than a policy holds"));
        }
        Ok(())
    }

    fn check(&self) -> Result<(), CarryFault> {
        self.limits()?;
        self.change.check()?;
        let mut seen = HashSet::with_capacity(self.servers.len());
        for server in &self.servers {
            let docs = [(server.head, server.in_head), (server.next, server.in_next)];
            let fault = if check_server_name(server.name).is_err() {
                CarryFault::Name("a server name that is no server name")
            } else if !seen.insert(server.name) {
                CarryFault::Invalid("a server named twice")
            } else if !server.in_head && !server.in_next {
                CarryFault::Invalid("a server of neither policy")
            } else if docs.iter().any(|(doc, holds)| doc.is_some() && !holds) {
                CarryFault::Invalid("a document of a policy that lacks the server")
            } else if docs
                .iter()
                .filter_map(|(doc, _)| *doc)
                .any(|doc| doc.tenant != self.change.tenant || doc.server != server.name)
            {
                CarryFault::Scope("a document of another tenant or server")
            } else {
                continue;
            };
            return Err(fault);
        }
        Ok(())
    }
}

/// A [`CarryServer`] with what every record judged on it shares: the judges of its documents, built once so that a
/// document costs 1 judge however many records are judged on it, and which listed records head's walk retires there,
/// as 1 bit for each listed record by its position, so that a server keeps no ID and no other record however many its
/// walk retires.
struct Server<'a> {
    at: CarryServer<'a>,
    head: OnceCell<Judge<'a>>,
    next: OnceCell<Judge<'a>>,
    retired: OnceCell<Vec<u64>>,
}

impl<'a> Server<'a> {
    fn head(&self) -> Option<&Judge<'a>> {
        let judge = |doc| Judge::of_grants(doc);
        self.at.head.map(|doc| self.head.get_or_init(|| judge(doc)))
    }

    fn next(&self) -> Option<&Judge<'a>> {
        let judge = |doc| Judge::of_grants(doc);
        self.at.next.map(|doc| self.next.get_or_init(|| judge(doc)))
    }
}

/// A judged server of a listed record's scope: its judges, the record as head's document counts
/// it, which is `None` on a server that only next holds, and whether step 1 skips the record there. A skipped server is
/// still judged, because a helper is never sent the owner's own retire of a listed record.
struct OnServer<'r, 'a> {
    name: &'a str,
    head: Option<(&'r Judge<'a>, Counted)>,
    next: &'r Judge<'a>,
    skipped: bool,
}

/// What step 1 reads of a listed record on every server, read once for the record: its position among the listed
/// records, whether any record retires it, and which of its retirers acted under head ([`Run::retires_under_head`]).
struct Ended<'a> {
    held: &'a Held,
    listed_at: Option<usize>,
    retired: bool,
    under_head: HashSet<&'a str>,
}

/// 1 run of [`plan`].
struct Run<'i, 'a> {
    input: &'i CarryInput<'a>,
    tenant: &'a str,
    /// The records in ascending ID order, and by ID.
    records: Vec<&'a Held>,
    by_id: HashMap<&'a str, &'a Held>,
    /// The records in ID order whose retires name a record of the input, each with those records, and the position of
    /// each in that list by its ID. A retire of a record that the input lacks is read here once and never on a server.
    retirers: Vec<Retirer<'a>>,
    targets: HashMap<&'a str, usize>,
    /// The records that retire each record of the input, in ID order and each once, by its ID.
    retires_of: HashMap<&'a str, Vec<&'a Held>>,
    /// The servers in name order.
    servers: Vec<Server<'a>>,
    /// The judges of the policies' projections, which hold no admin principal: head's judges a retire on a server of
    /// head with no document, and next's a record's case where no document of next prices it.
    head: Judge<'a>,
    next: Judge<'a>,
    /// The classes of each record's entries by every judge above, by the record's address, since every record that a
    /// run reads is 1 element of its input. Every rule reads a record's entries through them, so it reads 1 entry of
    /// each class.
    classes: HashMap<*const Held, Classes<'a>>,
    /// The records that the change lists, before step 1's skip, each with its position among them, and the retirers
    /// that name a listed record, each with only those.
    listed: HashMap<&'a str, usize>,
    named: Vec<Named<'a>>,
}

impl<'i, 'a> Run<'i, 'a> {
    fn new(input: &'i CarryInput<'a>) -> Result<Self, CarryFault> {
        let tenant = input.change.tenant;
        let records = in_id_order(input.records, tenant)?;
        let by_id: HashMap<&str, &Held> = records
            .iter()
            .map(|&held| (held.id.as_str(), held))
            .collect();
        let retirers = Retirer::all(records.iter().copied(), &by_id);
        let mut retires_of: HashMap<&str, Vec<&Held>> = HashMap::new();
        for retirer in &retirers {
            for target in &retirer.targets {
                retires_of.entry(&target.id).or_default().push(retirer.held);
            }
        }
        let targets = retirers.iter().enumerate();
        let targets = targets
            .map(|(at, retirer)| (retirer.held.id.as_str(), at))
            .collect();
        let server = |&at| Server {
            at,
            head: OnceCell::new(),
            next: OnceCell::new(),
            retired: OnceCell::new(),
        };
        let mut servers: Vec<Server<'a>> = input.servers.iter().map(server).collect();
        servers.sort_unstable_by(|a, b| a.at.name.cmp(b.at.name));
        let mut run = Self {
            input,
            tenant,
            by_id,
            records,
            retirers,
            targets,
            retires_of,
            servers,
            head: Judge::of_policy(input.change.head),
            next: Judge::of_policy(input.change.next),
            classes: HashMap::new(),
            listed: HashMap::new(),
            named: Vec::new(),
        };
        let documents = run
            .servers
            .iter()
            .flat_map(|server| server.head().into_iter().chain(server.next()));
        let universe = Universe::of(documents.chain([&run.head, &run.next]));
        let classes = run
            .records
            .iter()
            .map(|&held| (ptr::from_ref(held), universe.classes(&held.record.add)));
        run.classes = classes.collect();
        Ok(run)
    }

    /// The classes of `held`'s entries, which the run holds for every record of its input.
    fn classes(&self, held: &Held) -> &Classes<'a> {
        self.classes
            .get(&ptr::from_ref(held))
            .expect("every record of the input has its classes")
    }

    /// The records of the input that `held`'s retires name, each once.
    fn targets_of(&self, held: &Held) -> &[&'a Held] {
        let at = self.targets.get(held.id.as_str());
        at.map_or(&[][..], |&at| &self.retirers[at].targets)
    }

    /// Lists every record that a dropped key of its role signed and that is in a case by next, and then judges each,
    /// so that a skip can read any listed record and none depends on another's skip.
    fn plan(mut self) -> Vec<DroppedRecord<'a>> {
        let mut listed = Vec::new();
        for &held in &self.records {
            if let Some(case) = self.case_of(held) {
                listed.push((held, case));
            }
        }
        let positions = listed.iter().enumerate();
        self.listed = positions
            .map(|(at, (held, _))| (held.id.as_str(), at))
            .collect();
        let at = |target: &Held| self.listed.get(target.id.as_str()).copied();
        let named = self.retirers.iter().map(|retirer| Named::of(retirer, at));
        self.named = named.filter(|named| !named.targets.is_empty()).collect();
        let records = listed.into_iter();
        records
            .filter_map(|(held, case)| self.judge(held, case))
            .collect()
    }

    /// The case of a record that a dropped key of its own role signed, by next, or `None` for any other record and one
    /// that keeps full support (revocation.md, "The 2 cases"). It is priced by next's document of each server of next
    /// in its scope, by next's projection once, blind, for the servers that lack one, and by next's projection alone
    /// when no server of next is in its scope.
    fn case_of(&self, held: &Held) -> Option<CarryCase> {
        if !self.input.change.signed_by_dropped(held) {
            return None;
        }
        let have = self.next.counted_in(held, self.classes(held)).signers;
        if have == 0 {
            return Some(CarryCase::NoSigner);
        }
        let (mut priced, mut blind) = (false, false);
        for server in self.in_scope(held) {
            let Some(next) = server.next() else {
                blind = true;
                continue;
            };
            priced = true;
            if self.below_need(next, false, held, have) {
                return Some(CarryCase::BelowNeed);
            }
        }
        let below = (blind || !priced) && self.below_need(&self.next, blind, held, have);
        below.then_some(CarryCase::BelowNeed)
    }

    /// Whether `have` signatures are fewer than the record needs by `judge`. A record that has the judge's threshold
    /// reads none of its entries, because no need is above the threshold.
    fn below_need(&self, judge: &Judge<'a>, blind: bool, held: &Held, have: usize) -> bool {
        have < judge.threshold() && have < self.need(judge, blind, held)
    }

    /// The signatures that the record needs by `judge`: for an owner record the most that an entry of it or of a held
    /// target of its retires needs, and 1 for any other role. A `blind` judge asks the threshold for every entry that
    /// is not a key, which may be on an admin principal of the document that it lacks.
    fn need(&self, judge: &Judge<'a>, blind: bool, held: &Held) -> usize {
        if held.record.role != HeldRole::Owner {
            return 1;
        }
        let need = |shape: &Shape| {
            if blind && !matches!(shape, Shape::Key(_)) {
                judge.threshold()
            } else {
                judge.need(shape)
            }
        };
        let shapes = |held: &Held| self.classes(held).shapes.iter().copied();
        let price = |target: &&'a Held| most_needed(shapes(target), need);
        let own = most_needed(shapes(held), need);
        self.targets_of(held)
            .iter()
            .map(price)
            .fold(own, usize::max)
    }

    fn reaches(&self, held: &Held, server: &str) -> bool {
        applies_to(&held.record, self.tenant, Some(server))
    }

    /// The servers of next that the record's scope reaches, in name order: every server for a record of the tenant, and
    /// the 1 server of its name, found by its name in the sorted servers, for a record of 1 server ([`applies_to`]).
    fn in_scope<'s>(&'s self, held: &Held) -> impl Iterator<Item = &'s Server<'a>> {
        let servers = match &held.record.scope {
            _ if held.record.tenant != self.tenant => &[][..],
            RevocationScope::Tenant => &self.servers[..],
            RevocationScope::Server(name) => {
                let at = self
                    .servers
                    .binary_search_by(|server| server.at.name.cmp(name));
                at.map_or(&[][..], |at| &self.servers[at..=at])
            }
        };
        servers.iter().filter(|server| server.at.in_next)
    }

    /// The listed record's verdicts, or `None` when step 1 skips it on every judged server of its scope and every
    /// server of its scope is judged, which is known before head's documents count the record. Its entries are judged
    /// by class, 1 entry of each, so a record costs its classes times its servers and not its entries times them.
    fn judge(&self, held: &'a Held, case: CarryCase) -> Option<DroppedRecord<'a>> {
        let servers: Vec<&Server<'a>> = self.in_scope(held).collect();
        let under_head = self.retires_under_head(held, &servers);
        let ended = Ended {
            held,
            listed_at: self.listed.get(held.id.as_str()).copied(),
            retired: !self.retires_of(held).is_empty(),
            under_head,
        };
        let (mut unjudged, mut ends) = (Vec::new(), Vec::with_capacity(servers.len()));
        for server in servers {
            match server.next() {
                Some(next) if !server.at.in_head || server.at.head.is_some() => {
                    ends.push((server, next, self.ended_on(&ended, server, next)));
                }
                _ => unjudged.push(server.at.name),
            }
        }
        if unjudged.is_empty() && !ends.is_empty() && ends.iter().all(|(.., skip)| skip.is_some()) {
            return None;
        }
        let judged = ends.iter().map(|(server, ..)| server.at.name).collect();
        let skipped = ends.iter().filter_map(|&(.., skip)| skip).collect();
        let classes = self.classes(held);
        let on: Vec<OnServer> = ends
            .into_iter()
            .map(|(server, next, skip)| OnServer {
                name: server.at.name,
                head: server
                    .head()
                    .map(|head| (head, head.counted_in(held, classes))),
                next,
                skipped: skip.is_some(),
            })
            .collect();
        let group = Group::of(&on);
        let shapes = classes.shapes.iter();
        let by_class: Vec<Verdict<'a>> = shapes
            .map(|shape| self.entry_verdict(&on, &group, held, shape))
            .collect();
        let entries = classes
            .of_entry
            .iter()
            .map(|&class| by_class[class].clone());
        // A retire's verdict reads only its target, so a record that repeats a target is judged once for it.
        let mut of_target: HashMap<&str, RetireVerdict<'a>> = HashMap::new();
        let retires = held.record.retire.iter().map(|id| {
            let verdict = of_target
                .entry(id.as_str())
                .or_insert_with(|| self.retire_verdict(&on, &group, id));
            verdict.clone()
        });
        let (entries, retires) = (entries.collect(), retires.collect());
        Some(DroppedRecord {
            held,
            case,
            judged,
            unjudged,
            skipped,
            entries,
            retires,
        })
    }

    /// Where a retire ended the record on a judged server (step 1): on a server of both, when head's walk retires it,
    /// and on a server that only next holds, by the first retire of it in ID order that reaches the server and that
    /// acted under head, or may have, or is of a listed record and would act there by next's document.
    fn ended_on(
        &self,
        ended: &Ended<'a>,
        server: &Server<'a>,
        next: &Judge<'a>,
    ) -> Option<Skip<'a>> {
        let name = server.at.name;
        if !ended.retired {
            return None;
        }
        if let Some(head) = server.head() {
            let retired = server.retired.get_or_init(|| self.retired_listed(head));
            let at = ended.listed_at;
            let ends = at.is_some_and(|at| retired[at / 64] >> (at % 64) & 1 == 1);
            return ends.then_some(Skip {
                server: name,
                by: None,
            });
        }
        let ends = |retirer: &&&Held| {
            let acted = ended.under_head.contains(retirer.id.as_str());
            self.reaches(retirer, name) && (acted || self.kept_by_next(retirer, ended.held, next))
        };
        let by = self.retires_of(ended.held).iter().find(ends);
        by.map(|&retirer| Skip {
            server: name,
            by: Some(retirer.id.as_str()),
        })
    }

    /// Which listed records head's walk retires on the server of `head` ([`Judge::retired_ids`]), as 1 bit for each by
    /// its position among the listed records. It reads each retirer and each listed target once, and no target that is
    /// not listed, since only a listed record is ever asked about.
    fn retired_listed(&self, head: &Judge<'a>) -> Vec<u64> {
        let walk = Walk {
            counted: &|held| head.counted_in(held, self.classes(held)),
            price: &|target| head.price_in(self.classes(target)),
        };
        let mut bits = vec![0; self.listed.len().div_ceil(64)];
        for at in head.retired_among(&self.named, self.listed.len(), &walk) {
            bits[at / 64] |= 1 << (at % 64);
        }
        bits
    }

    fn retires_of(&self, held: &Held) -> &[&'a Held] {
        let retirers = self.retires_of.get(held.id.as_str());
        retirers.map_or(&[][..], Vec::as_slice)
    }

    /// The records whose retire of `target` acted under head on a server whose document of head the caller holds, or
    /// would have by head's projection on a server of head whose document it lacks, where a skip is the safe verdict,
    /// since a carry never gives back what the owner may have ended (carryrun.go:331-362). It is read once for the
    /// record, and is empty when no server of `servers` is one that only next holds.
    fn retires_under_head(&self, target: &'a Held, servers: &[&Server<'a>]) -> HashSet<&'a str> {
        if servers.iter().all(|server| server.at.in_head) {
            return HashSet::new();
        }
        let classes = self.classes(target);
        let acted = |retirer: &&Held| {
            self.servers.iter().any(|server| {
                let judge = match server.head() {
                    Some(judge) => judge,
                    None if server.at.in_head => &self.head,
                    None => return false,
                };
                let counted = || judge.counted_in(retirer, self.classes(retirer));
                self.reaches(retirer, server.at.name)
                    && self.reaches(target, server.at.name)
                    && judge.retires(counted(), target, classes)
            })
        };
        let retirers = self.retires_of(target).iter().copied().filter(acted);
        retirers.map(|retirer| retirer.id.as_str()).collect()
    }

    /// Whether a retire of a listed record would end `target` on a server that only next holds if it were carried:
    /// conditions 1 and 3 of "Retires" by next's document, with its 1 carried signature.
    fn kept_by_next(&self, retirer: &Held, target: &Held, next: &Judge<'a>) -> bool {
        self.listed.contains_key(retirer.id.as_str())
            && target.record.retire.is_empty()
            && next.holds_in(retirer, self.classes(retirer), 1)
    }

    /// The verdict on 1 entry (rules 5, 6 and 8): it acted under head on each judged server of both, and on each judged
    /// server render would not skip it by next's document with its own role and 1 signature, which keeps a change from
    /// moving a narrowing entry onto admin access, and the owner may revoke it there.
    fn entry_verdict(
        &self,
        on: &[OnServer<'_, 'a>],
        group: &Group<'a>,
        held: &Held,
        shape: &Shape,
    ) -> Verdict<'a> {
        let role = &held.record.role;
        self.decide(on.iter(), group, |server| {
            let acted = server
                .head
                .map(|(head, counted)| acts(head, role, counted, shape));
            let next = server.next;
            let refusal = if acted == Some(false) {
                Some(CarryReason::DidNotAct(server.name))
            } else if next.now_admin(role, 1, shape) {
                Some(CarryReason::RenderSkips(server.name))
            } else if next.check(&HeldRole::Owner, shape).is_err() {
                Some(CarryReason::OwnerRow(server.name))
            } else {
                None
            };
            (acted == Some(true), refusal)
        })
    }

    /// The verdict on 1 retire, judged on the judged servers that its target applies to: on a server of both it acted
    /// when head's document retires the target by the record's signatures, and on a server that only next holds the
    /// carried copy's 1 signature has to pay the target's price by next's document.
    fn retire_verdict(
        &self,
        on: &[OnServer<'_, 'a>],
        group: &Group<'a>,
        target: &str,
    ) -> RetireVerdict<'a> {
        let Some(&target) = self.by_id.get(target) else {
            let gated = self.input.change.threshold_above_1();
            let reason = Some(if gated {
                CarryReason::Threshold
            } else {
                CarryReason::TargetNotServed
            });
            let verdict = Verdict {
                acted_on: group.none.clone(),
                carry_on: group.none.clone(),
                reason,
            };
            return RetireVerdict {
                verdict,
                served: false,
            };
        };
        let reached: Vec<&OnServer> = on
            .iter()
            .filter(|server| self.reaches(target, server.name))
            .collect();
        // A target of the tenant reaches every judged server, so its retires share the record's group.
        let narrowed;
        let group = if reached.len() == on.len() {
            group
        } else {
            narrowed = Group::of(reached.iter().copied());
            &narrowed
        };
        let classes = self.classes(target);
        let verdict = self.decide(reached.into_iter(), group, |server| {
            let passes = match server.head {
                Some((head, counted)) => head.retires(counted, target, classes),
                None => server.next.retired_by(target, classes, 1),
            };
            let refusal = (!passes).then_some(CarryReason::DidNotAct(server.name));
            (passes && server.head.is_some(), refusal)
        });
        RetireVerdict {
            verdict,
            served: true,
        }
    }

    /// Folds each judged server's outcome, whether the item acted there under head and why it is not carried there,
    /// into 1 verdict (rule 8): carried when the item passes on every judged server, 1 that step 1 skips included, and
    /// on the servers that step 1 leaves the record in. `group` is [`Group::of`] the servers of `on`.
    fn decide<'r>(
        &self,
        on: impl Iterator<Item = &'r OnServer<'r, 'a>>,
        group: &Group<'a>,
        outcome: impl Fn(&OnServer<'r, 'a>) -> (bool, Option<CarryReason<'a>>),
    ) -> Verdict<'a>
    where
        'a: 'r,
    {
        let mut acted_on = Vec::new();
        let mut refusal = None;
        for server in on {
            let (acted, why) = outcome(server);
            if acted && !server.skipped {
                acted_on.push(server.name);
            }
            refusal = refusal.or(why);
        }
        let reason = match refusal {
            _ if self.input.change.threshold_above_1() => Some(CarryReason::Threshold),
            None if group.kept.is_empty() => Some(CarryReason::NoJudgedServer),
            refusal => refusal,
        };
        let carry_on = if reason.is_none() {
            &group.kept
        } else {
            &group.none
        };
        Verdict {
            acted_on: group.acted(acted_on),
            carry_on: carry_on.clone(),
            reason,
        }
    }
}

/// The server sets that the verdicts on a listed record's items share, for the judged servers that an item reaches:
/// those where step 1 leaves the record in, which is where a carried item is carried, those of them with a document of
/// head, which are the most that an item acted on, and none.
struct Group<'a> {
    kept: Servers<'a>,
    with_head: Servers<'a>,
    none: Servers<'a>,
}

impl<'a> Group<'a> {
    fn of<'r>(on: impl IntoIterator<Item = &'r OnServer<'r, 'a>>) -> Self
    where
        'a: 'r,
    {
        let kept: Vec<&OnServer> = on.into_iter().filter(|server| !server.skipped).collect();
        let with_head = kept.iter().filter(|server| server.head.is_some());
        Self {
            with_head: with_head.map(|server| server.name).collect(),
            kept: kept.iter().map(|server| server.name).collect(),
            none: Arc::new([]),
        }
    }

    /// `acted_on`, the servers in name order where an item acted, as a share of the group's: an item acts only on a
    /// server with a document of head where step 1 leaves its record in, so 1 that acted on as many is the whole set.
    fn acted(&self, acted_on: Vec<&'a str>) -> Servers<'a> {
        if acted_on.len() == self.with_head.len() {
            self.with_head.clone()
        } else if acted_on.is_empty() {
            self.none.clone()
        } else {
            acted_on.into()
        }
    }
}

/// Whether an entry of a record that `judge` counted acted by its document: a key of its role signed
/// it, since a host keeps no copy of a record that none signed, its role may revoke the entry there, and render does
/// not skip it. It judges the entry alone, since a host never demotes a record that it admitted.
fn acts(judge: &Judge<'_>, role: &HeldRole, counted: Counted, shape: &Shape) -> bool {
    counted.signers > 0
        && judge.check(role, shape).is_ok()
        && !judge.now_admin(role, counted.signers, shape)
}
