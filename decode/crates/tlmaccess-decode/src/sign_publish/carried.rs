//! What the 1 approval of a `sign-publish` says of the dropped keys' records (revocation.md, "What the owner's tool
//! does", its last paragraphs; signer.md, "The dropped keys' records"): the lines that lead the headlines, then the
//! listing of every listed record in the change, and 1 detail row for each.
//!
//! The headlines come in revocation.md's order. The floor's headline comes first when the request passes the floor
//! after the pair, then the count headline when more than 16 entries regain or may regain, then 1 line that joins the
//! headline of each such entry with `; `, then each "loses ... again" line of a retire of an agent or delegated record
//! on a line of its own, which the count headline does not count, then the count of what the pairs keep. Each is 1
//! line, because every text of a description is printable ASCII.
//!
//! An item lapses where it acted under head and no pair keeps it, matched as `carry::check` matches a pair's item. The
//! describer judges what acted by the plan of `carry::checked`, and expiry by the context's clock, which only filters
//! what it lists, and never an entry that a pair keeps, because the helper signs that pair. Its work and its text grow
//! with the entries and retires of the listed records times the servers that each names, and with no join of records
//! against records: each item is matched to the pairs by 1 lookup, and each retire to its target by 1. Case 2 reads
//! next's document of each judged server once for each of its items, which only a record that a key of next also signed
//! costs.
//!
//! The words that every description of a revocation record shares come from `revocation::describe::ends`: a line names
//! its servers by [`Reach`], which takes the first of 4 forms that fits, so the text of 1 line stays within a constant
//! of its entry's size at any number of servers; [`who_and_what`] words an entry in a headline; [`Headlines`] counts
//! the headlines for the count headline's tail; and [`retire_sentence`] names what a retire ends. This module keeps
//! what is the carry's own: the items and their status, the lead of the count headline, and the owner room.

use std::collections::{BTreeSet, HashMap, HashSet};

use crate::KeyLine;
use crate::carry::{
    CarryCase, CarryInput, CarryReason, Counted, DroppedRecord, Held, Judge, Skip, Target, Verdict,
};
use crate::description::Detail;
use crate::names::RevocationScope;
use crate::policy::Doc as PolicyDoc;
use crate::revocation::{
    Entry, Headlines, HeldRole, RETIRE_LEAD, Reach, Record, Scope, Shape, named_entry,
    retire_sentence, who_and_what,
};
use crate::show::{counted, joined, number};
use crate::text::{Text, escape};

/// The seconds of grace after an entry's `not_after` while it still counts (revocation.md, "Expiry and the clock").
const GRACE: i64 = 604_800;
/// The bytes after the pair that every helper takes (signer.md, "The batches").
const FLOOR: usize = 16 << 20;
/// The entries of the owner room of 1 server (revocation.md, "What is stored").
const OWNER_ROOM: usize = 40_000;

/// The texts that the dropped keys' records add to the publish's description.
pub(crate) struct Carried {
    /// The lines that come before the publish's own headline, in their order.
    pub(super) headlines: Vec<Text>,
    /// The sentences that the change lists after the policy's and the bundles'.
    pub(super) change: Vec<Text>,
    pub(super) details: Vec<Detail>,
}

/// What the describer reads: the carry's input and the plan that `carry::checked` held the pairs to, the pairs, the
/// context's clock, and the bytes of the request's chunks after the pair.
pub(super) struct Request<'r, 'a> {
    pub(super) input: &'r CarryInput<'a>,
    pub(super) plan: &'r [DroppedRecord<'a>],
    pub(super) pairs: &'r [Record],
    pub(super) now: i64,
    pub(super) bytes: Bytes,
}

/// The bytes of a request's chunks after the pair, as the floor counts them, each chunk with its length prefix.
pub(super) struct Bytes {
    /// The bundles, host-key pairs and the login certificate.
    pub(super) rest: usize,
    /// Each entry, in the order of the input's records.
    pub(super) entries: Vec<usize>,
    /// Each record pair, in the order of the pairs.
    pub(super) pairs: Vec<usize>,
}

/// Where the pairs keep 1 item: at tenant scope, and on each server of a server pair.
#[derive(Default)]
struct Scopes<'p> {
    tenant: bool,
    servers: HashSet<&'p str>,
}

/// 1 entry or retire of a listed record, as the description words it.
struct Item<'p, 'a> {
    record: &'p DroppedRecord<'a>,
    verdict: &'p Verdict<'a>,
    /// The servers where a pair keeps it, and whether a tenant pair keeps it on its record's whole scope.
    kept: Vec<&'a str>,
    tenant_kept: bool,
    /// The servers where it acted under head and lapses, and whether it also stops on every server enrolled later.
    lapses: Vec<&'a str>,
    later: bool,
    /// Whether an entry is past its grace by the context's clock, which only a pair that keeps it lists.
    expired: bool,
}

impl Item<'_, '_> {
    fn is_kept(&self) -> bool {
        self.tenant_kept || !self.kept.is_empty()
    }

    fn acted(&self) -> bool {
        !self.verdict.acted_on.is_empty()
    }

    /// Whether its revocation stops anywhere: on a server where it lapses, or on every server enrolled later.
    fn stops(&self) -> bool {
        !self.lapses.is_empty() || self.later
    }

    /// Whether it gives access back, which an entry's "regains" headline and a retire's "loses ... again" line say: it
    /// acted under head and stops somewhere, even where a pair keeps it elsewhere.
    fn gives_back(&self) -> bool {
        self.acted() && self.stops()
    }

    /// The servers where its revocation stops, as a headline or a "loses ... again" line names them.
    fn reach(&self) -> Reach<'_, '_> {
        Reach::regains(
            &self.lapses,
            self.later,
            Scope {
                judged: &self.record.judged,
                unjudged: &self.record.unjudged,
            },
        )
    }
}

/// The servers that a line names as judged servers of `record`'s scope, such as those where step 1 skips it.
fn judged_reach<'s, 'a>(record: &'s DroppedRecord<'a>, named: &'s [&'a str]) -> Reach<'s, 'a> {
    let scope = Scope {
        judged: &record.judged,
        unjudged: &[],
    };
    Reach::servers(named, scope)
}

/// Describes the listed records of `request`.
pub(super) fn describe(request: &Request<'_, '_>) -> Carried {
    let describer = Describer::new(request);
    let records = describer.in_request_order();
    let mut headlines = Vec::new();
    let mut freed = Vec::new();
    let mut tally = Tally::default();
    let mut change = Vec::new();
    let mut details = Vec::new();
    let mut counts: Vec<(usize, usize)> = vec![(0, 0); request.input.change.dropped.len()];
    for record in &records {
        let entries = describer.entries(record);
        let retires = describer.retires(record);
        let regains: Vec<Vec<Text>> = entries
            .iter()
            .map(|(entry, item)| describer.headlines_of(entry, item, &mut tally))
            .collect();
        if let Some(count) = describer
            .dropped_signer(record.held)
            .and_then(|at| counts.get_mut(at))
        {
            // An item that gives access back lapses somewhere, even where a pair keeps it elsewhere, so the count never
            // says less than the headlines and the "loses ... again" lines.
            let entries = entries
                .iter()
                .zip(&regains)
                .map(|((_, item), regains)| (item, !regains.is_empty()));
            let retires = retires
                .iter()
                .map(|retire| (&retire.item, retire.item.gives_back()));
            for (item, lapses) in entries.chain(retires) {
                if item.is_kept() && !lapses {
                    count.0 += 1;
                } else {
                    count.1 += 1;
                }
            }
        }
        headlines.extend(regains.into_iter().flatten());
        let freeing = retires.iter().filter(|retire| retire.ends_a_room_record());
        freed.extend(freeing.flat_map(|retire| loses_again(retire, request.now)));
        change.push(listing(record, &entries, &retires, request.now));
        details.push(detail(record, entries.len(), retires.len()));
    }
    let mut lines: Vec<Text> = describer.flood().into_iter().collect();
    if tally.headlines.is_grouped() {
        lines.push(describer.count_headline(&tally));
    }
    if !headlines.is_empty() {
        lines.push(Text::join([joined("; ", headlines), Text::fixed(".")]));
    }
    lines.extend(
        freed
            .into_iter()
            .map(|line| Text::join([line, Text::fixed(".")])),
    );
    lines.extend(describer.count_sentence(&counts));
    change.extend(describer.dropped_roles());
    change.extend(describer.owner_room());
    Carried {
        headlines: lines,
        change,
        details,
    }
}

/// What the count headline reads of the headlines, taken as each is written: the shared count, and what is the carry's
/// own.
#[derive(Default)]
struct Tally<'a> {
    headlines: Headlines<'a>,
    /// The dropped keys that signed the headlined records, in the order of their first signatures.
    keys: Vec<&'a KeyLine>,
    /// Whether a headlined record is of case 2, which leaves out "only" from the count headline.
    below_need: bool,
}

/// What the describer reads once for the request.
struct Describer<'r, 'a> {
    request: &'r Request<'r, 'a>,
    kept: HashMap<Target<'r>, Scopes<'r>>,
    /// Each record of the input by its ID, and the position of its entry in the request.
    by_id: HashMap<&'a str, &'a Held>,
    position: HashMap<&'a str, usize>,
    /// The judges of next's documents, by server, for the records of case 2, whose entries lapse by next's needs.
    next: HashMap<&'a str, Judge<'a>>,
}

impl<'r, 'a> Describer<'r, 'a> {
    fn new(request: &'r Request<'r, 'a>) -> Self {
        let mut kept: HashMap<Target<'r>, Scopes<'r>> = HashMap::new();
        for pair in request.pairs {
            let entries = pair.add.iter().map(|entry| Target::of(&entry.shape));
            for target in entries.chain(pair.retire.iter().map(|id| Target::Retire(id))) {
                let scopes = kept.entry(target).or_default();
                match &pair.scope {
                    RevocationScope::Tenant => scopes.tenant = true,
                    RevocationScope::Server(name) => {
                        scopes.servers.insert(name);
                    }
                }
            }
        }
        let records = request.input.records.iter();
        let case_2 = request
            .plan
            .iter()
            .any(|record| record.case == CarryCase::BelowNeed);
        let next = request.input.servers.iter().filter(|_| case_2);
        Self {
            request,
            kept,
            by_id: records
                .clone()
                .map(|held| (held.id.as_str(), held))
                .collect(),
            position: records
                .enumerate()
                .map(|(at, held)| (held.id.as_str(), at))
                .collect(),
            next: next
                .filter_map(|server| Some((server.name, Judge::of_grants(server.next?))))
                .collect(),
        }
    }

    /// The listed records in the order of their entries in the request (revocation.md: "in the order of the records as
    /// the caller supplies them").
    fn in_request_order(&self) -> Vec<&'r DroppedRecord<'a>> {
        let mut records: Vec<&DroppedRecord> = self.request.plan.iter().collect();
        records.sort_by_key(|record| self.position.get(record.held.id.as_str()).copied());
        records
    }

    /// The position in the change's dropped keys of the first that signed `held` in its role.
    fn dropped_signer(&self, held: &Held) -> Option<usize> {
        let dropped = &self.request.input.change.dropped;
        dropped.iter().position(|dropped| {
            dropped.role == held.record.role
                && held
                    .signers
                    .iter()
                    .any(|signer| signer.wire() == dropped.key.wire())
        })
    }

    /// The entries of `record` that still count by the context's clock, each as an item, and those past it that a pair
    /// keeps, because the helper signs the pair whatever the clock says (revocation.md, "Expiry and the clock"), so the
    /// owner reads every entry that the pairs hold.
    fn entries(&self, record: &'r DroppedRecord<'a>) -> Vec<(&'a Entry, Item<'r, 'a>)> {
        let judges = self.case_2_judges(record);
        let entries = record.held.record.add.iter().zip(&record.entries);
        entries
            .map(|(entry, verdict)| {
                let lapses = lapses_by_case(judges.as_deref(), |at| {
                    at.counted.signers < at.judge.need(&entry.shape)
                });
                let target = Target::of(&entry.shape);
                let item = self.item(record, verdict, &target, lapses.as_ref());
                let expired = !counts(self.request.now, &entry.shape);
                (entry, Item { expired, ..item })
            })
            .filter(|(_, item)| !item.expired || item.is_kept())
            .collect()
    }

    /// The retires of `record`, each with the ID that it names and its target when the request holds it.
    fn retires(&self, record: &'r DroppedRecord<'a>) -> Vec<Retire<'r, 'a>> {
        let judges = self.case_2_judges(record);
        let retires = record.held.record.retire.iter().zip(&record.retires);
        retires
            .map(|(id, retire)| {
                let target = self.by_id.get(id.as_str()).copied();
                let price = |judge: &Judge| {
                    let entries = target.map_or(&[][..], |target| &target.record.add[..]);
                    entries
                        .iter()
                        .map(|entry| judge.need(&entry.shape))
                        .fold(1, usize::max)
                };
                let lapses = lapses_by_case(judges.as_deref(), |at| {
                    retire_lapses(at.counted, price(at.judge))
                });
                Retire {
                    id,
                    target,
                    item: self.item(
                        record,
                        &retire.verdict,
                        &Target::Retire(id),
                        lapses.as_ref(),
                    ),
                }
            })
            .collect()
    }

    /// For a record of case 2, each judged server with next's judge there and how that judge counts the record, read
    /// once for the record, and `None` for a record of case 1, all of whose items lapse.
    fn case_2_judges(&self, record: &DroppedRecord<'a>) -> Option<Vec<Support<'_, 'a>>> {
        (record.case == CarryCase::BelowNeed).then(|| {
            let judged = record
                .judged
                .iter()
                .filter_map(|&server| self.next.get(server).map(|judge| (server, judge)));
            judged
                .map(|(server, judge)| Support {
                    server,
                    judge,
                    counted: judge.counted(record.held),
                })
                .collect()
        })
    }

    fn item(
        &self,
        record: &'r DroppedRecord<'a>,
        verdict: &'r Verdict<'a>,
        target: &Target<'_>,
        lapses_by_case: Option<&HashSet<&'a str>>,
    ) -> Item<'r, 'a> {
        let none = Scopes::default();
        let scopes = self.kept.get(target).unwrap_or(&none);
        let tenant = record.held.record.scope == RevocationScope::Tenant;
        let tenant_kept =
            tenant && scopes.tenant && verdict.carried() && record.covers_scope(&verdict.carry_on);
        let kept: Vec<&str> = if tenant_kept {
            verdict.carry_on.to_vec()
        } else {
            let carried = verdict.carry_on.iter();
            carried
                .copied()
                .filter(|server| scopes.servers.contains(server))
                .collect()
        };
        // A tenant pair keeps the item on every judged server, and it acted only on judged servers, so nothing lapses.
        let lapses: Vec<&str> = if tenant_kept {
            Vec::new()
        } else {
            let held: HashSet<&str> = kept.iter().copied().collect();
            let acted = verdict.acted_on.iter().copied();
            acted
                .filter(|server| lapses_by_case.is_none_or(|lapse| lapse.contains(server)))
                .filter(|server| !held.contains(server))
                .collect()
        };
        let lapses_somewhere = lapses_by_case.is_none_or(|lapse| !lapse.is_empty());
        Item {
            record,
            verdict,
            later: tenant && !verdict.acted_on.is_empty() && !tenant_kept && lapses_somewhere,
            kept,
            tenant_kept,
            lapses,
            expired: false,
        }
    }

    /// The count headline of revocation.md: how many headlines follow, what they name, where, and who signed them.
    fn count_headline(&self, tally: &Tally<'a>) -> Text {
        let (judged, unjudged) = self.judged_servers();
        let scope = Scope {
            judged: &judged,
            unjudged: &unjudged,
        };
        let only = if tally.below_need {
            " revocations that "
        } else {
            " revocations that only "
        };
        Text::join([
            number(tally.headlines.count()),
            Text::fixed(only),
            joined(
                " or ",
                tally.keys.iter().map(|key| escape(&key.fingerprint())),
            ),
            Text::fixed(" signed stop when this takes effect"),
            tally.headlines.giving_back(scope),
        ])
    }

    /// Every server that the describer judged for a listed record, and every other server that a listed record lists,
    /// each in name order, which the count headline reads as the tenant's.
    fn judged_servers(&self) -> (Vec<&'a str>, Vec<&'a str>) {
        let mut judged = BTreeSet::new();
        let mut unjudged = BTreeSet::new();
        let mut last = None;
        for record in self.request.plan {
            let lists = (&record.judged[..], &record.unjudged[..]);
            if last != Some(lists) {
                judged.extend(lists.0);
                unjudged.extend(lists.1);
                last = Some(lists);
            }
        }
        unjudged.retain(|server| !judged.contains(server));
        (judged.into_iter().collect(), unjudged.into_iter().collect())
    }

    /// The headlines of 1 entry, which it also takes into `tally`: "regains" where it acted and lapses, and "may regain"
    /// on the servers that the carry does not judge, where it is never offered as kept. An entry past its grace gives
    /// back nothing, so it has none.
    fn headlines_of(&self, entry: &Entry, item: &Item<'r, 'a>, tally: &mut Tally<'a>) -> Vec<Text> {
        let mut headlines = Vec::new();
        if item.expired {
            return headlines;
        }
        let (who, what) = who_and_what(&entry.shape);
        if item.gives_back() {
            headlines.push(Text::join([
                who.clone(),
                Text::fixed(" regains "),
                what.clone(),
                Text::fixed(" on "),
                item.reach().line(),
                Text::fixed(" when this takes effect"),
            ]));
            self.note(tally, &who, &item.lapses, item.later, item.record);
        }
        let unjudged = &item.record.unjudged;
        if !unjudged.is_empty() {
            headlines.push(Text::join([
                who.clone(),
                Text::fixed(" may regain "),
                what,
                Text::fixed(" on "),
                Reach::may_regain(unjudged).line(),
            ]));
            self.note(tally, &who, unjudged, false, item.record);
        }
        headlines
    }

    /// Takes the headline of an entry's line into `tally`: what it names, where, and which dropped keys signed its record.
    fn note(
        &self,
        tally: &mut Tally<'a>,
        who: &Text,
        named: &[&'a str],
        later: bool,
        record: &DroppedRecord<'a>,
    ) {
        tally.headlines.note(who, named, later);
        for key in self.dropped_signers(record.held) {
            if !tally.keys.iter().any(|seen| seen.wire() == key.wire()) {
                tally.keys.push(key);
            }
        }
        tally.below_need |= record.case == CarryCase::BelowNeed;
    }

    /// The dropped keys of `held`'s role among its signers, in the order of its signatures.
    fn dropped_signers(&self, held: &'a Held) -> impl Iterator<Item = &'a KeyLine> {
        let dropped = &self.request.input.change.dropped;
        let role = &held.record.role;
        held.signers.iter().filter(move |signer| {
            dropped
                .iter()
                .any(|dropped| dropped.role == *role && dropped.key.wire() == signer.wire())
        })
    }

    /// "It keeps N revocations of <key>, M lapse." with 1 clause for each dropped key that signed a listed record, by
    /// the first dropped key that signed each.
    fn count_sentence(&self, counts: &[(usize, usize)]) -> Option<Text> {
        let dropped = &self.request.input.change.dropped;
        let clauses = dropped
            .iter()
            .zip(counts)
            .filter(|(_, (kept, lapse))| kept + lapse > 0);
        let clauses: Vec<Text> = clauses
            .map(|(dropped, (kept, lapse))| {
                Text::join([
                    Text::fixed("keeps "),
                    counted(*kept, "revocation", "revocations"),
                    Text::fixed(" of "),
                    key_name(self.request.input.change.head, &dropped.role, dropped.key),
                    Text::fixed(", "),
                    number(lapse),
                    Text::fixed(if *lapse == 1 { " lapses" } else { " lapse" }),
                ])
            })
            .collect();
        (!clauses.is_empty()).then(|| {
            Text::join([
                Text::fixed("It "),
                joined("; it ", clauses),
                Text::fixed("."),
            ])
        })
    }

    /// The floor's headline, when the request's chunks after the pair pass 16,777,216 bytes without the narrowing key's
    /// records and the pairs that carry only their items.
    fn flood(&self) -> Option<Text> {
        let bytes = &self.request.bytes;
        let records = self.request.input.records.iter().zip(&bytes.entries);
        let entries: usize = records
            .filter(|(held, _)| held.record.role != HeldRole::Narrowing)
            .map(|(_, bytes)| bytes)
            .sum();
        let narrowing = self.narrowing_targets();
        let pairs = self.request.pairs.iter().zip(&bytes.pairs);
        let pairs: usize = pairs
            .filter(|(pair, _)| {
                let mut items = pair.add.iter().map(|entry| Target::of(&entry.shape));
                !items.all(|target| narrowing.contains(&target)) || pair.add.is_empty()
            })
            .map(|(_, bytes)| bytes)
            .sum();
        (bytes.rest + entries + pairs > FLOOR).then(|| {
            Text::fixed(
                "This change carries more than 16,777,216 bytes after the policy, besides the narrowing key's records and their copies, so a dropped key may have flooded its records: drop the carried entries and retires of every dropped key but the narrowing key in 1 step, and re-issue what you want of them in owner records of your own.",
            )
        })
    }

    /// The entries that only listed records of the narrowing key hold, which their carried copies hold.
    fn narrowing_targets(&self) -> HashSet<Target<'r>> {
        let mut roles: HashMap<Target<'r>, bool> = HashMap::new();
        for record in self.request.plan {
            let narrowing = record.held.record.role == HeldRole::Narrowing;
            for entry in &record.held.record.add {
                *roles.entry(Target::of(&entry.shape)).or_insert(true) &= narrowing;
            }
        }
        roles
            .into_iter()
            .filter(|&(_, only)| only)
            .map(|(target, _)| target)
            .collect()
    }

    /// The sentences of a dropped narrowing key or read key (revocation.md, "What the owner's tool does", step 2.1).
    fn dropped_roles(&self) -> Vec<Text> {
        let dropped = &self.request.input.change.dropped;
        let narrowing = dropped.iter().any(|key| key.role == HeldRole::Narrowing);
        let read = dropped.iter().any(|key| key.role == HeldRole::Agent);
        let mut sentences = Vec::new();
        if narrowing {
            sentences.push(Text::fixed(
                "The narrowing key is dropped, and a carried entry of it can act on a server that refused it for its cap.",
            ));
        }
        if narrowing || read {
            sentences.push(Text::fixed(
                "A carried entry of the narrowing key or a read key can act on a server that refused its record for another entry, where it never took effect.",
            ));
        }
        sentences
    }

    /// The sentence of revocation.md's owner room, when the pairs carry 40,000 entries or more for 1 server.
    fn owner_room(&self) -> Option<Text> {
        let mut tenant = 0;
        let mut servers: HashMap<&str, usize> = HashMap::new();
        for pair in self.request.pairs {
            match &pair.scope {
                RevocationScope::Tenant => tenant += pair.add.len(),
                RevocationScope::Server(name) => {
                    *servers.entry(name).or_default() += pair.add.len();
                }
            }
        }
        let next = self
            .request
            .input
            .servers
            .iter()
            .filter(|server| server.in_next);
        let mut next: Vec<&str> = next.map(|server| server.name).collect();
        next.sort_unstable();
        let full: Vec<&str> = (next.iter().copied())
            .filter(|name| tenant + servers.get(name).copied().unwrap_or(0) >= OWNER_ROOM)
            .collect();
        // Every full server is judged, since a server pair is carried only on a judged server and a tenant pair needs a
        // tenant record that covers its whole scope, so form 3 can say "every judged server" of what `full` names.
        let (judged, unjudged) = self.judged_servers();
        let scope = Scope {
            judged: &judged,
            unjudged: &unjudged,
        };
        (!full.is_empty()).then(|| {
            Text::join([
                Text::fixed("The carried entries for "),
                Reach::servers(&full, scope).line(),
                Text::fixed(" reach 40,000, which fills the owner room there, so later owner records there are refused with Cap."),
            ])
        })
    }
}

/// Whether an entry still counts by the clock `now`: it has no `not_after`, or `now` is at most 7 days past it.
fn counts(now: i64, shape: &Shape) -> bool {
    shape.not_after().is_none_or(|not_after| {
        i64::try_from(not_after).is_ok_and(|not_after| now <= not_after.saturating_add(GRACE))
    })
}

/// The listing of 1 record: its ID, its case and what the case does, then each entry that still counts at the clock
/// `now` and each retire, with a line for each entry of a retire's target that it gives back and that still counts,
/// then 1 line for each retire that makes step 1 skip it, which names the servers where it does.
fn listing<'a>(
    record: &DroppedRecord<'a>,
    entries: &[(&'a Entry, Item<'_, 'a>)],
    retires: &[Retire<'_, 'a>],
    now: i64,
) -> Text {
    let mut sentences = vec![Text::join([
        Text::fixed("The dropped key's record "),
        escape(&record.held.id),
        Text::fixed(case_text(record.case)),
    ])];
    for (entry, item) in entries {
        sentences.push(Text::join([
            Text::fixed("An entry revokes "),
            named_entry(entry),
            Text::fixed(". It"),
            status(item),
            Text::fixed("."),
        ]));
    }
    for retire in retires {
        let item = &retire.item;
        // The carry lists a retire whose target the coordinator does not serve, and names it by its ID alone.
        let sentence = retire.target.map_or_else(
            || {
                Text::join([
                    Text::fixed(RETIRE_LEAD),
                    escape(retire.id),
                    Text::fixed(", which the coordinator does not serve."),
                ])
            },
            |target| retire_sentence(retire.id, target),
        );
        sentences.push(Text::join([
            sentence,
            Text::fixed(" It"),
            status(item),
            Text::fixed("."),
        ]));
        for line in loses_again(retire, now) {
            sentences.push(Text::join([line, Text::fixed(".")]));
        }
    }
    for (by, servers) in skipped_by(&record.skipped) {
        let by = by.map_or_else(
            || Text::fixed("a retire that acted under the stored policy ended it"),
            |by| {
                Text::join([
                    Text::fixed("the retire in the record "),
                    escape(by),
                    Text::fixed(" ends it"),
                ])
            },
        );
        sentences.push(Text::join([
            Text::fixed("It is skipped on "),
            judged_reach(record, &servers).line(),
            Text::fixed(", where "),
            by,
            Text::fixed("."),
        ]));
    }
    joined(" ", sentences)
}

/// The "<who> loses <what> again on <servers>" line, with no full stop, of each entry of `retire`'s target that it gives
/// back and that still counts at the clock `now`. A retire gives nothing back unless it acted under head and stops.
fn loses_again(retire: &Retire<'_, '_>, now: i64) -> Vec<Text> {
    let ended = retire.target.filter(|_| retire.item.gives_back());
    let given_back = ended.iter().flat_map(|target| &target.record.add);
    let on = retire.item.reach().line();
    given_back
        .filter(|entry| counts(now, &entry.shape))
        .map(|entry| {
            let (who, what) = who_and_what(&entry.shape);
            Text::join([
                who,
                Text::fixed(" loses "),
                what,
                Text::fixed(" again on "),
                on.clone(),
            ])
        })
        .collect()
}

/// The servers where step 1 skips a record, for each retire that ends it there (`None` where head's walk does), in the
/// order of each one's first server, so that a record gets 1 line for each retire and not 1 for each server.
fn skipped_by<'a>(skipped: &[Skip<'a>]) -> Vec<(Option<&'a str>, Vec<&'a str>)> {
    let mut at: HashMap<Option<&str>, usize> = HashMap::new();
    let mut groups: Vec<(Option<&str>, Vec<&str>)> = Vec::new();
    for skip in skipped {
        let group = *at.entry(skip.by).or_insert_with(|| {
            groups.push((skip.by, Vec::new()));
            groups.len() - 1
        });
        groups[group].1.push(skip.server);
    }
    groups
}

fn detail(record: &DroppedRecord<'_>, entries: usize, retires: usize) -> Detail {
    Detail::new(
        Text::join([
            Text::fixed("dropped key's record "),
            escape(&record.held.id),
        ]),
        Text::join([
            Text::fixed(match record.case {
                CarryCase::NoSigner => "case 1, ",
                CarryCase::BelowNeed => "case 2, ",
            }),
            counted(entries, "entry", "entries"),
            Text::fixed(", "),
            counted(retires, "retire", "retires"),
        ]),
    )
}

/// 1 retire of a listed record: the ID that it names, its target when the request holds it, and its item.
struct Retire<'r, 'a> {
    id: &'a str,
    target: Option<&'a Held>,
    item: Item<'r, 'a>,
}

impl Retire<'_, '_> {
    /// Whether its target is a record of an agent or a delegation. A retire of one frees the room of a dropped key's
    /// records at the coordinator (revocation.md, "The agent and delegated rooms"), so when it lapses the owner has to
    /// see it among the headlines and sign it again, which a retire of any other record does not need.
    fn ends_a_room_record(&self) -> bool {
        self.target.is_some_and(|target| {
            matches!(target.record.role, HeldRole::Agent | HeldRole::Delegated(_))
        })
    }
}

/// How next's document of 1 server counts a record of case 2: its judge, and the signatures by keys of next that it
/// finds, which the record's items are held to.
struct Support<'j, 'a> {
    server: &'a str,
    judge: &'j Judge<'a>,
    counted: Counted,
}

/// Whether a retire of a target that costs `price` signatures stops acting in a record that its document `counted`, which
/// it does for every retire when its own signatures do not support the record, whatever the target costs (revocation.md,
/// "The 2 cases").
const fn retire_lapses(counted: Counted, price: usize) -> bool {
    counted.refused || counted.signers < price
}

/// The servers among `judges` where an item lapses by case 2, which `lapses` says of each (revocation.md, "The 2
/// cases"), or `None` for case 1, where every item lapses.
fn lapses_by_case<'a>(
    judges: Option<&[Support<'_, 'a>]>,
    lapses: impl Fn(&Support<'_, 'a>) -> bool,
) -> Option<HashSet<&'a str>> {
    let judges = judges?;
    Some(
        judges
            .iter()
            .filter(|at| lapses(at))
            .map(|at| at.server)
            .collect(),
    )
}

/// What a case does to what lapses (revocation.md, "The 2 cases").
const fn case_text(case: CarryCase) -> &'static str {
    match case {
        CarryCase::NoSigner => {
            " has no signer left: no key of its role in the new policy signed it, so it reaches no server enrolled under the new policy, it stops counting at the routine CA, and every entry and retire of it lapses unless a record pair keeps it."
        }
        CarryCase::BelowNeed => {
            " is below its need: keys of its role in the new policy signed it, but fewer than an entry or a retire's target needs, so its entries that touch admin access and the retires whose price it no longer meets lapse, and its other entries still act."
        }
    }
}

/// Whether a pair keeps an item, where it acted under head, and why it is not carried.
fn status(item: &Item<'_, '_>) -> Text {
    let mut parts = Vec::new();
    if item.tenant_kept {
        parts.push(Text::fixed(" is kept at tenant scope"));
    } else if !item.kept.is_empty() {
        parts.push(Text::join([
            Text::fixed(" is kept on "),
            judged_reach(item.record, &item.kept).line(),
        ]));
    } else if let Some(reason) = item.verdict.reason {
        parts.push(Text::join([
            Text::fixed(" is not carried, because "),
            reason_text(reason),
        ]));
    } else {
        parts.push(Text::fixed(
            " is carried and dropped from every record pair",
        ));
    }
    if item.acted() {
        parts.push(Text::join([
            Text::fixed(", and it acted under the stored policy on "),
            judged_reach(item.record, &item.verdict.acted_on).line(),
        ]));
    } else {
        parts.push(Text::fixed(
            ", and it never acted under the stored policy on a judged server",
        ));
    }
    if item.expired {
        parts.push(Text::fixed(
            ", and it is past its expiry, which the pair that keeps it does not check",
        ));
    }
    Text::join(parts)
}

fn reason_text(reason: CarryReason<'_>) -> Text {
    let on = |phrase: &'static str, server: &str| Text::join([Text::fixed(phrase), escape(server)]);
    match reason {
        CarryReason::Threshold => Text::fixed("an admin_threshold is above 1"),
        CarryReason::TargetNotServed => Text::fixed("the coordinator does not serve its target"),
        CarryReason::NoJudgedServer => Text::fixed("no server of its scope is judged"),
        CarryReason::DidNotAct(server) => on("it did not act under the stored policy on ", server),
        CarryReason::RenderSkips(server) => {
            on("the new grants of its server would skip it on ", server)
        }
        CarryReason::OwnerRow(server) => {
            on("the owner may not revoke it by the new grants of ", server)
        }
    }
}

/// The name of a dropped key in the count: an admin key's label, a read key's device, or the narrowing key.
fn key_name(head: &PolicyDoc, role: &HeldRole, key: &KeyLine) -> Text {
    let same = |other: &KeyLine| other.wire() == key.wire();
    let label = match role {
        HeldRole::Owner => head
            .admin_keys
            .iter()
            .find(|admin| same(&admin.key))
            .map(|admin| &admin.label),
        HeldRole::Agent => head
            .read_keys
            .iter()
            .find(|read| same(&read.key))
            .map(|read| &read.device),
        HeldRole::Narrowing | HeldRole::Delegated(_) => None,
    };
    label.map_or_else(|| Text::fixed("the narrowing key"), |label| escape(label))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A record of case 2 is below its need only when next's threshold is above 1, and a `sign-publish` that changes the
    /// admin keys then needs that many of the new policy's own signatures, which the helper's 1 never meets
    /// (`PublishFault::NeedsOwnKeys`). So no request reaches this through `decode`, and the rule is held here.
    #[test]
    fn a_retire_of_an_unsupported_record_lapses_whatever_its_target_costs() {
        let supported = Counted {
            signers: 1,
            refused: false,
        };
        let rows = [
            ("supported, its price met", supported, 1, false),
            ("supported, its price not met", supported, 2, true),
            (
                "unsupported, a price of 1",
                Counted {
                    refused: true,
                    ..supported
                },
                1,
                true,
            ),
        ];
        for (name, counted, price, lapses) in rows {
            assert_eq!(retire_lapses(counted, price), lapses, "{name}");
        }
    }
}
