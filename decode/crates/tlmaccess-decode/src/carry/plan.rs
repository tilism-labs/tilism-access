//! What a change that drops a key that signs records lists, and what of it the owner's records sign again: the port of
//! `pkg/bundle`'s `PlanCarry` (carry.go, carryrun.go) with its `Clock` zero, as a helper leaves it (revocation.md,
//! "What the owner's tool does", step 2), so no record is spent and every entry counts.

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};

use super::judge::applies_to;
use super::{CarryChange, CarryFault, Counted, DroppedKey, Held, Judge};
use crate::grants;
use crate::names::check_server_name;
use crate::revocation::{HeldRole, Shape};

/// The most servers that a change names: head's and next's 4,096 each, when it replaces every host.
const MAX_CARRY_SERVERS: usize = 2 * 4096;
/// The most records that a coordinator stores for 1 server (revocation.md, "What is stored").
const SERVER_RECORDS: usize = 200_000;
/// The most keys that a change drops: 16 admin keys, 16 read keys and the narrowing key.
const MAX_DROPPED: usize = 2 * 16 + 1;

/// 1 server of the tenant, as the carry knows it (Go's `CarryServer`).
#[derive(Clone, Copy, Debug)]
pub struct CarryServer<'a> {
    pub name: &'a str,
    pub in_head: bool,
    pub in_next: bool,
    /// The server's grants document of head, or `None` when the caller holds none or head lacks the server.
    pub head: Option<&'a grants::Doc>,
    /// The server's bundle under next, or for a helper the base of a server of both that the request has none for.
    pub next: Option<&'a grants::Doc>,
}

/// Everything that [`plan`] reads (Go's `CarryInput` with no clock).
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

/// What the carry decides of 1 entry or 1 retire of a listed record (Go's `Verdict`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Verdict<'a> {
    /// The judged servers, in name order, where it acted under head and step 1 leaves its record in.
    pub acted_on: Vec<&'a str>,
    /// The servers, in name order, where it is carried: every judged server of its scope, and for a retire that its
    /// target applies to, where step 1 leaves its record in. It is empty when it is not carried.
    pub carry_on: Vec<&'a str>,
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
/// retire is carried and where, by the rules of Go's `PlanCarry` (carry.go:200-237) with no clock, so the owner's tool
/// and a helper's check 4 agree. The bounds are read first, and input that shows nothing to carry lists none.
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
/// servers and at least 1 (Go's `checkCarryBounds`), since the spec caps only each server's total.
pub(super) fn check_bounds(servers: usize, records: usize) -> Result<(), CarryFault> {
    if servers > MAX_CARRY_SERVERS {
        Err(CarryFault::Limit("more servers than 2 policies hold"))
    } else if records > servers.max(1).saturating_mul(SERVER_RECORDS) {
        Err(CarryFault::Limit("more records than the servers' total"))
    } else {
        Ok(())
    }
}

impl CarryInput<'_> {
    fn check(&self) -> Result<(), CarryFault> {
        check_bounds(self.servers.len(), self.records.len())?;
        if self.change.dropped.len() > MAX_DROPPED {
            return Err(CarryFault::Limit("more dropped keys than a policy holds"));
        }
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

/// A [`CarryServer`] with what every record judged on it shares: the judges of its documents, built when a rule first
/// reads them so that a document costs 1 judge (Go's `docScope`), and what head's walk retires there.
struct Server<'a> {
    at: CarryServer<'a>,
    head: OnceCell<Judge<'a>>,
    next: OnceCell<Judge<'a>>,
    retired: OnceCell<HashSet<&'a str>>,
}

impl<'a> Server<'a> {
    fn head(&self) -> Option<&Judge<'a>> {
        self.at
            .head
            .map(|doc| self.head.get_or_init(|| Judge::of_grants(doc)))
    }

    fn next(&self) -> Option<&Judge<'a>> {
        self.at
            .next
            .map(|doc| self.next.get_or_init(|| Judge::of_grants(doc)))
    }
}

/// A judged server of a listed record's scope (Go's `judgedServer`): its judges, the record as head's document counts
/// it, which is `None` on a server that only next holds, and whether step 1 skips the record there. A skipped server is
/// still judged, because a helper is never sent the owner's own retire of a listed record.
struct OnServer<'r, 'a> {
    name: &'a str,
    head: Option<(&'r Judge<'a>, Counted)>,
    next: &'r Judge<'a>,
    skipped: bool,
}

/// 1 run of [`plan`] (Go's `carryRun`).
struct Run<'i, 'a> {
    input: &'i CarryInput<'a>,
    tenant: &'a str,
    /// The records in ascending ID order, by ID, and the records that retire each, by its ID.
    records: Vec<&'a Held>,
    by_id: HashMap<&'a str, &'a Held>,
    retires_of: HashMap<&'a str, Vec<&'a Held>>,
    /// The servers in name order.
    servers: Vec<Server<'a>>,
    /// The judges of the policies' projections, which hold no admin principal: head's judges a retire on a server of
    /// head with no document, and next's a record's case where no document of next prices it.
    head: Judge<'a>,
    next: Judge<'a>,
    /// The records that the change lists, before step 1's skip.
    listed: HashSet<&'a str>,
}

impl<'i, 'a> Run<'i, 'a> {
    fn new(input: &'i CarryInput<'a>) -> Result<Self, CarryFault> {
        let tenant = input.change.tenant;
        let mut records: Vec<&Held> = input.records.iter().collect();
        if records.iter().any(|held| held.record.tenant != tenant) {
            return Err(CarryFault::Scope("a record of another tenant"));
        }
        records.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        if records.windows(2).any(|pair| pair[0].id == pair[1].id) {
            return Err(CarryFault::DuplicateId("a record held twice"));
        }
        let mut retires_of: HashMap<&str, Vec<&Held>> = HashMap::new();
        for &held in &records {
            for id in &held.record.retire {
                retires_of.entry(id).or_default().push(held);
            }
        }
        let server = |&at| Server {
            at,
            head: OnceCell::new(),
            next: OnceCell::new(),
            retired: OnceCell::new(),
        };
        let mut servers: Vec<Server<'a>> = input.servers.iter().map(server).collect();
        servers.sort_unstable_by(|a, b| a.at.name.cmp(b.at.name));
        let by_id = records.iter().map(|&held| (held.id.as_str(), held));
        Ok(Self {
            input,
            tenant,
            by_id: by_id.collect(),
            records,
            retires_of,
            servers,
            head: Judge::of_policy(input.change.head),
            next: Judge::of_policy(input.change.next),
            listed: HashSet::new(),
        })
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
        self.listed = listed.iter().map(|(held, _)| held.id.as_str()).collect();
        let records = listed.into_iter();
        records
            .filter_map(|(held, case)| self.judge(held, case))
            .collect()
    }

    /// The case of a record that a dropped key of its own role signed, by next, or `None` for any other record and one
    /// that keeps full support (revocation.md, "The 2 cases"). It is priced by next's document of each server of next
    /// in its scope, by next's projection once, blind, for the servers that lack one, and by next's projection alone
    /// when no server of next is in its scope (Go's `nextPricers`).
    fn case_of(&self, held: &Held) -> Option<CarryCase> {
        let signed = |key: &DroppedKey| {
            let wire = key.key.wire();
            key.role == held.record.role && held.signers.iter().any(|signer| signer.wire() == wire)
        };
        if !self.input.change.dropped.iter().any(signed) {
            return None;
        }
        let have = self.next.counted(held).signers;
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
            if have < self.need(next, false, held) {
                return Some(CarryCase::BelowNeed);
            }
        }
        let below = (blind || !priced) && have < self.need(&self.next, blind, held);
        below.then_some(CarryCase::BelowNeed)
    }

    /// The signatures that the record needs by `judge`: for an owner record the most that an entry of it or of a held
    /// target of its retires needs, and 1 for any other role. A `blind` judge asks the threshold for every entry that
    /// is not a key, which may be on an admin principal of the document that it lacks.
    fn need(&self, judge: &Judge<'a>, blind: bool, held: &Held) -> usize {
        if held.record.role != HeldRole::Owner {
            return 1;
        }
        let retire = held.record.retire.iter();
        let targets = retire.filter_map(|id| self.by_id.get(id.as_str()));
        let own = held.record.add.iter();
        let shapes = own.chain(targets.flat_map(|target| &target.record.add));
        let need = |shape: &Shape| {
            if blind && !matches!(shape, Shape::Key(_)) {
                judge.threshold()
            } else {
                judge.need(shape)
            }
        };
        shapes.map(|entry| need(&entry.shape)).fold(1, usize::max)
    }

    fn reaches(&self, held: &Held, server: &str) -> bool {
        applies_to(&held.record, self.tenant, Some(server))
    }

    /// The servers of next that the record's scope reaches, in name order.
    fn in_scope<'s>(&'s self, held: &Held) -> impl Iterator<Item = &'s Server<'a>> {
        let reaches = move |server: &&Server| self.reaches(held, server.at.name);
        self.servers
            .iter()
            .filter(|server| server.at.in_next)
            .filter(reaches)
    }

    /// The listed record's verdicts, or `None` when step 1 skips it on every judged server of its scope and every
    /// server of its scope is judged.
    fn judge(&self, held: &'a Held, case: CarryCase) -> Option<DroppedRecord<'a>> {
        let servers: Vec<&Server<'a>> = self.in_scope(held).collect();
        let under_head = self.retires_under_head(held, &servers);
        let (mut judged, mut unjudged, mut skipped, mut on) = (vec![], vec![], vec![], vec![]);
        for server in servers {
            let name = server.at.name;
            let next = match server.next() {
                Some(next) if !server.at.in_head || server.at.head.is_some() => next,
                _ => {
                    unjudged.push(name);
                    continue;
                }
            };
            judged.push(name);
            let skip = self.ended_on(held, server, next, &under_head);
            let base = server.head().map(|judge| (judge, judge.counted(held)));
            let skipped_here = skip.is_some();
            on.push(OnServer {
                name,
                head: base,
                next,
                skipped: skipped_here,
            });
            skipped.extend(skip);
        }
        if unjudged.is_empty() && !on.is_empty() && on.iter().all(|server| server.skipped) {
            return None;
        }
        let (add, retire) = (held.record.add.iter(), held.record.retire.iter());
        let entries = add
            .map(|entry| self.entry_verdict(&on, held, &entry.shape))
            .collect();
        let retires = retire.map(|id| self.retire_verdict(&on, id)).collect();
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
        held: &Held,
        server: &Server<'a>,
        next: &Judge<'a>,
        under_head: &HashSet<&str>,
    ) -> Option<Skip<'a>> {
        let name = server.at.name;
        if let Some(head) = server.head() {
            let retired = server
                .retired
                .get_or_init(|| head.retired_ids(self.input.records));
            return retired.contains(held.id.as_str()).then_some(Skip {
                server: name,
                by: None,
            });
        }
        let ends = |retirer: &&&Held| {
            let acted = under_head.contains(retirer.id.as_str());
            self.reaches(retirer, name) && (acted || self.kept_by_next(retirer, held, next))
        };
        let by = self.retires_of(held).iter().find(ends);
        by.map(|&retirer| Skip {
            server: name,
            by: Some(retirer.id.as_str()),
        })
    }

    fn retires_of(&self, held: &Held) -> &[&'a Held] {
        let retirers = self.retires_of.get(held.id.as_str());
        retirers.map_or(&[][..], Vec::as_slice)
    }

    /// The records whose retire of `target` acted under head on a server whose document of head the caller holds, or
    /// would have by head's projection on a server of head whose document it lacks, where a skip is the safe verdict,
    /// since a carry never gives back what the owner may have ended (carryrun.go:331-362). It is read once for the
    /// record, and is empty when no server of `servers` is one that only next holds.
    fn retires_under_head(&self, target: &Held, servers: &[&Server<'a>]) -> HashSet<&'a str> {
        if servers.iter().all(|server| server.at.in_head) {
            return HashSet::new();
        }
        let acted = |retirer: &&Held| {
            self.servers.iter().any(|server| {
                let judge = match server.head() {
                    Some(judge) => judge,
                    None if server.at.in_head => &self.head,
                    None => return false,
                };
                self.reaches(retirer, server.at.name)
                    && self.reaches(target, server.at.name)
                    && judge.retires(judge.counted(retirer), &target.record)
            })
        };
        let retirers = self.retires_of(target).iter().copied().filter(acted);
        retirers.map(|retirer| retirer.id.as_str()).collect()
    }

    /// Whether a retire of a listed record would end `target` on a server that only next holds if it were carried:
    /// conditions 1 and 3 of "Retires" by next's document, with its 1 carried signature.
    fn kept_by_next(&self, retirer: &Held, target: &Held, next: &Judge<'a>) -> bool {
        self.listed.contains(retirer.id.as_str())
            && target.record.retire.is_empty()
            && next.holds(&retirer.record, 1)
    }

    /// The verdict on 1 entry (rules 5, 6 and 8): it acted under head on each judged server of both, and on each judged
    /// server render would not skip it by next's document with its own role and 1 signature, which keeps a change from
    /// moving a narrowing entry onto admin access, and the owner may revoke it there.
    fn entry_verdict(&self, on: &[OnServer<'_, 'a>], held: &Held, shape: &Shape) -> Verdict<'a> {
        let role = &held.record.role;
        self.decide(on.iter(), |server| {
            let acted = server
                .head
                .map(|(head, counted)| acts(head, role, counted, shape));
            let refusal = if acted == Some(false) {
                Some(CarryReason::DidNotAct(server.name))
            } else if server.next.now_admin(role, 1, shape) {
                Some(CarryReason::RenderSkips(server.name))
            } else if server.next.check(&HeldRole::Owner, shape).is_err() {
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
    fn retire_verdict(&self, on: &[OnServer<'_, 'a>], target: &str) -> RetireVerdict<'a> {
        let Some(&target) = self.by_id.get(target) else {
            let gated = self.input.change.threshold_above_1();
            let reason = Some(if gated {
                CarryReason::Threshold
            } else {
                CarryReason::TargetNotServed
            });
            let verdict = Verdict {
                reason,
                ..Verdict::default()
            };
            return RetireVerdict {
                verdict,
                served: false,
            };
        };
        let reached = on.iter().filter(|server| self.reaches(target, server.name));
        let verdict = self.decide(reached, |server| {
            let passes = match server.head {
                Some((head, counted)) => head.retires(counted, &target.record),
                None => server.next.retired_by(&target.record, 1),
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
    /// on the servers that step 1 leaves the record in.
    fn decide<'r>(
        &self,
        on: impl Iterator<Item = &'r OnServer<'r, 'a>>,
        outcome: impl Fn(&OnServer<'r, 'a>) -> (bool, Option<CarryReason<'a>>),
    ) -> Verdict<'a>
    where
        'a: 'r,
    {
        let mut verdict = Verdict::default();
        let mut refusal = None;
        for server in on {
            let (acted, why) = outcome(server);
            if !server.skipped {
                verdict.acted_on.extend(acted.then_some(server.name));
                verdict.carry_on.push(server.name);
            }
            refusal = refusal.or(why);
        }
        verdict.reason = match refusal {
            _ if self.input.change.threshold_above_1() => Some(CarryReason::Threshold),
            None if verdict.carry_on.is_empty() => Some(CarryReason::NoJudgedServer),
            refusal => refusal,
        };
        if verdict.reason.is_some() {
            verdict.carry_on.clear();
        }
        verdict
    }
}

/// Whether an entry of a record that `judge` counted acted by its document (Go's `scope.acts`): a key of its role signed
/// it, since a host keeps no copy of a record that none signed, its role may revoke the entry there, and render does
/// not skip it. It judges the entry alone, since a host never demotes a record that it admitted.
fn acts(judge: &Judge<'_>, role: &HeldRole, counted: Counted, shape: &Shape) -> bool {
    counted.signers > 0
        && judge.check(role, shape).is_ok()
        && !judge.now_admin(role, counted.signers, shape)
}
