//! What the 1 approval of a `sign-publish` says of the dropped keys' records (revocation.md, "What the owner's tool
//! does", its last paragraphs; signer.md, "The dropped keys' records"): the lines that lead the headlines, then the
//! listing of every listed record in the change, and 1 detail row for each.
//!
//! The headlines come in revocation.md's order. The floor's headline comes first when the request passes the floor
//! after the pair, then the count headline when more than 16 entries regain or may regain, then 1 line that joins the
//! headline of each such entry with `; `, then the count of what the pairs keep. Each is 1 line, because every text of
//! a description is printable ASCII.
//!
//! An item lapses where it acted under head and no pair keeps it, matched as `carry::check` matches a pair's item. The
//! describer judges what acted by the plan of `carry::checked`, and expiry by the context's clock, which only filters
//! what it lists, and never an entry that a pair keeps, because the helper signs that pair. Its work and its text grow
//! with the entries and retires of the listed records times the servers that each names, and with no join of records
//! against records: each item is matched to the pairs by 1 lookup, and each retire to its target by 1. A line names its
//! servers by [`Reach`], which takes the first of 4 forms that fits, so the text of 1 line stays within a constant of
//! its entry's size at any number of servers. Case 2 reads next's document of each judged server once for each of its
//! items, which only a record that a key of next also signed costs.

use std::collections::{BTreeSet, HashMap, HashSet};

use crate::KeyLine;
use crate::carry::{
    CarryCase, CarryInput, CarryReason, Counted, DroppedRecord, Held, Judge, Skip, Target, Verdict,
};
use crate::description::Detail;
use crate::names::RevocationScope;
use crate::policy::Doc as PolicyDoc;
use crate::revocation::{Entry, HeldRole, Record, Shape, named_entry};
use crate::show::{counted, forced_command, joined, list, number};
use crate::text::{Text, escape};

/// The seconds of grace after an entry's `not_after` while it still counts (revocation.md, "Expiry and the clock").
const GRACE: i64 = 604_800;
/// The headlines of lapsing entries past which a count headline leads them (revocation.md, the describer paragraph).
const GROUPED: usize = 16;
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

/// The most servers that a line names one by one, and the most that it leaves out of "every server ... but" (revocation.md,
/// "What the owner's tool does", the describer paragraph).
const NAMED: usize = 8;

/// The servers of a record's scope that a line tells its servers against: those that the carry judged, and those that
/// it did not.
struct Scope<'s, 'a> {
    judged: &'s [&'a str],
    unjudged: &'s [&'a str],
}

/// The servers that 1 line names, which `items` words by the first of the 4 forms of revocation.md that fits, so that
/// the text of a line stays within a constant of its entry's size at any number of servers. Every line that names
/// a list of servers goes through it, and each kind of line has its constructor, since only some may take form 3. The
/// reason that an item is not carried names 1 server, which is within a constant already.
struct Reach<'s, 'a> {
    /// The line's servers in name order, each one of the scope's servers or, when the revocation stops on every server
    /// enrolled later, of the tenant's.
    named: &'s [&'a str],
    /// Whether the revocation also stops on every server enrolled later.
    later: bool,
    /// What forms 1 and 3 are told against. A line whose servers lie outside it, as the servers that the carry did not
    /// judge do, has none.
    scope: Option<Scope<'s, 'a>>,
    /// Whether form 3 may name the servers that the line leaves out. Only a "may regain" headline, whose servers the
    /// carry did not judge, and the count headline, which joins the servers of many records, are denied it
    /// (revocation.md, "What the owner's tool does").
    complement: bool,
}

impl<'s, 'a> Reach<'s, 'a> {
    /// The servers of a "regains" headline or a "loses ... again" line of 1 record, where its revocation stops.
    fn regains(named: &'s [&'a str], later: bool, scope: Scope<'s, 'a>) -> Self {
        Self {
            named,
            later,
            scope: Some(scope),
            complement: true,
        }
    }

    /// The servers of any other line, which stop nowhere later and take all 4 forms.
    fn servers(named: &'s [&'a str], scope: Scope<'s, 'a>) -> Self {
        Self::regains(named, false, scope)
    }

    /// The servers that a line names as judged servers of `record`'s scope, such as those where step 1 skips it.
    fn judged(record: &'s DroppedRecord<'a>, named: &'s [&'a str]) -> Self {
        let scope = Scope {
            judged: &record.judged,
            unjudged: &[],
        };
        Self::servers(named, scope)
    }

    /// The servers of a "may regain" headline, which the carry did not judge and so lie outside every scope.
    fn may_regain(named: &'s [&'a str]) -> Self {
        Self {
            named,
            later: false,
            scope: None,
            complement: false,
        }
    }

    /// The servers of the count headline, a union across records of judged and unjudged servers, so that it takes
    /// forms 1, 2 and 4, in that order.
    fn count(named: &'s [&'a str], later: bool, scope: Scope<'s, 'a>) -> Self {
        Self {
            complement: false,
            ..Self::regains(named, later, scope)
        }
    }

    fn line(&self) -> Text {
        joined(", ", self.items())
    }

    /// The items of the list that names the servers, which are 1 phrase for the forms 1, 3 and 4.
    fn items(&self) -> Vec<Text> {
        let (named, later) = (self.named, self.later);
        let enrolled_later = || Text::fixed("every server enrolled later");
        let every = self.scope.as_ref().is_some_and(|scope| {
            later && scope.unjudged.is_empty() && named.len() == scope.judged.len()
        });
        if every {
            return vec![Text::fixed("every server of the tenant")];
        }
        if named.len() <= NAMED {
            let servers = named.iter().map(|server| escape(server));
            return servers.chain(later.then(enrolled_later)).collect();
        }
        if let Some(all_but) = self.all_but() {
            return vec![all_but];
        }
        let suffix = later.then_some(Text::fixed(" and every server enrolled later"));
        vec![Text::join(
            [number(named.len()), Text::fixed(" servers")]
                .into_iter()
                .chain(suffix),
        )]
    }

    /// Form 3: every server of the tenant, or every judged server of the scope, but the servers that the line does not
    /// name, when those are at most [`NAMED`].
    fn all_but(&self) -> Option<Text> {
        let scope = self.scope.as_ref().filter(|_| self.complement)?;
        let unjudged = if self.later { scope.unjudged } else { &[] };
        let left = (scope.judged.len() + unjudged.len()).checked_sub(self.named.len())?;
        if left > NAMED {
            return None;
        }
        let all = Text::fixed(if self.later {
            "every server of the tenant"
        } else {
            "every judged server of its scope"
        });
        let named: HashSet<&str> = self.named.iter().copied().collect();
        let mut out: Vec<&str> = (scope.judged.iter().chain(unjudged).copied())
            .filter(|server| !named.contains(server))
            .collect();
        // A line whose servers are not all in its scope leaves out another number than the count above, and has no form 3.
        if out.len() != left {
            return None;
        }
        if left == 0 {
            return Some(all);
        }
        out.sort_unstable();
        Some(Text::join([all, Text::fixed(" but "), list(out)]))
    }
}

/// Describes the listed records of `request`.
pub(super) fn describe(request: &Request<'_, '_>) -> Carried {
    let describer = Describer::new(request);
    let records = describer.in_request_order();
    let mut headlines = Vec::new();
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
        change.push(listing(record, &entries, &retires, request.now));
        details.push(detail(record, entries.len(), retires.len()));
    }
    let mut lines: Vec<Text> = describer.flood().into_iter().collect();
    if tally.count > GROUPED {
        lines.push(describer.count_headline(&tally));
    }
    if !headlines.is_empty() {
        lines.push(Text::join([joined("; ", headlines), Text::fixed(".")]));
    }
    lines.extend(describer.count_sentence(&counts));
    change.extend(describer.dropped_roles());
    change.extend(describer.owner_room());
    Carried {
        headlines: lines,
        change,
        details,
    }
}

/// What the count headline reads of the headlines, taken as each is written, so that it grows with the servers that they
/// name and the principals, and not with the number of headlines.
#[derive(Default)]
struct Tally<'a> {
    /// The headlines, those of the form "may regain" included.
    count: usize,
    /// The principals, certificates and keys that they name, each once.
    who: HashSet<String>,
    /// The servers that they name, and whether any stops on every server enrolled later.
    servers: HashSet<&'a str>,
    later: bool,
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
        let mut named: Vec<&str> = tally.servers.iter().copied().collect();
        named.sort_unstable();
        let (judged, unjudged) = self.judged_servers();
        let scope = Scope {
            judged: &judged,
            unjudged: &unjudged,
        };
        let reach = Reach::count(&named, tally.later, scope);
        let only = if tally.below_need {
            " revocations that "
        } else {
            " revocations that only "
        };
        Text::join([
            number(tally.count),
            Text::fixed(only),
            joined(
                " or ",
                tally.keys.iter().map(|key| escape(&key.fingerprint())),
            ),
            Text::fixed(" signed stop when this takes effect, giving back access to "),
            number(tally.who.len()),
            Text::fixed(" principals, certificates or keys on "),
            reach.line(),
            Text::fixed("."),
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
        tally.count += 1;
        if !tally.who.contains(who.as_str()) {
            tally.who.insert(who.as_str().to_owned());
        }
        tally.servers.extend(named);
        tally.later |= later;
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
        // The scope's servers are those that the describer judged (revocation.md, "What the owner's tool does"), so a
        // full server that it did not judge is no server of the scope and form 3 does not name it.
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
        let (item, ends) = (
            &retire.item,
            retire.target.map(|target| {
                let entries = target.record.add.iter().map(named_entry);
                Text::join([Text::fixed(", which holds "), joined("; ", entries)])
            }),
        );
        let served = ends.unwrap_or_else(|| Text::fixed(", which the coordinator does not serve"));
        sentences.push(Text::join([
            Text::fixed("A retire ends the record "),
            escape(retire.id),
            served,
            Text::fixed(". It"),
            status(item),
            Text::fixed("."),
        ]));
        let ended = retire.target.filter(|_| item.gives_back());
        let given_back = ended.iter().flat_map(|target| &target.record.add);
        let on = item.reach().line();
        for entry in given_back.filter(|entry| counts(now, &entry.shape)) {
            let (who, what) = who_and_what(&entry.shape);
            sentences.push(Text::join([
                who,
                Text::fixed(" loses "),
                what,
                Text::fixed(" again on "),
                on.clone(),
                Text::fixed("."),
            ]));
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
            Reach::judged(record, &servers).line(),
            Text::fixed(", where "),
            by,
            Text::fixed("."),
        ]));
    }
    joined(" ", sentences)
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
            Reach::judged(item.record, &item.kept).line(),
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
            Reach::judged(item.record, &item.verdict.acted_on).line(),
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

/// The `<who>` and `<what>` of an entry's headline.
fn who_and_what(shape: &Shape) -> (Text, Text) {
    let ca = |ca: &KeyLine| escape(&ca.fingerprint());
    match shape {
        Shape::Key(key) => (
            Text::join([Text::fixed("the key "), escape(&key.fingerprint())]),
            Text::fixed("every login it gives"),
        ),
        Shape::Serial { ca: of, serial, .. } => (
            Text::join([
                Text::fixed("the certificate of serial "),
                number(serial),
                Text::fixed(" under "),
                ca(of),
            ]),
            Text::fixed("its logins"),
        ),
        Shape::Id { ca: of, id, .. } => (
            Text::join([
                Text::fixed("the certificates of ID "),
                escape(id),
                Text::fixed(" under "),
                ca(of),
            ]),
            Text::fixed("their logins"),
        ),
        Shape::Principal { ca: of, principal } => (
            escape(principal),
            Text::join([Text::fixed("every line of "), ca(of)]),
        ),
        Shape::Line {
            ca: of,
            principal,
            command,
        } => (
            escape(principal),
            Text::join([
                Text::fixed("the line of "),
                ca(of),
                Text::fixed(" that runs "),
                forced_command(command),
            ]),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The names `s01` to `s20`, which are the judged servers of every row below, and `u1`, the unjudged one.
    fn judged() -> Vec<String> {
        (1..=20).map(|at| format!("s{at:02}")).collect()
    }

    /// The kinds of line that name servers, each built as the describer builds it.
    enum Kind {
        /// A "regains" headline or a "loses ... again" line.
        Regains,
        MayRegain,
        Count,
    }

    /// A row of a line's servers: how many of the judged servers it names, from the first, how many servers the carry
    /// judged and left unjudged, whether it also stops on every server enrolled later, the kind of line, and the words
    /// that name them.
    struct Row {
        name: &'static str,
        named: usize,
        judged: usize,
        unjudged: usize,
        later: bool,
        kind: Kind,
        want: &'static str,
    }

    const ROWS: [Row; 13] = [
        Row {
            name: "form 1",
            named: 20,
            judged: 20,
            unjudged: 0,
            later: true,
            kind: Kind::Regains,
            want: "every server of the tenant",
        },
        Row {
            name: "form 2 at 8 servers",
            named: 8,
            judged: 20,
            unjudged: 0,
            later: false,
            kind: Kind::Regains,
            want: "s01, s02, s03, s04, s05, s06, s07, s08",
        },
        Row {
            name: "form 2 at 8 servers and later",
            named: 8,
            judged: 20,
            unjudged: 0,
            later: true,
            kind: Kind::Regains,
            want: "s01, s02, s03, s04, s05, s06, s07, s08, every server enrolled later",
        },
        Row {
            name: "form 2 at no server and later",
            named: 0,
            judged: 20,
            unjudged: 0,
            later: true,
            kind: Kind::Regains,
            want: "every server enrolled later",
        },
        Row {
            name: "form 3 at 9 servers, 8 left out",
            named: 9,
            judged: 17,
            unjudged: 0,
            later: false,
            kind: Kind::Regains,
            want: "every judged server of its scope but s10, s11, s12, s13, s14, s15, s16, s17",
        },
        Row {
            name: "form 3 with an unjudged server and later",
            named: 20,
            judged: 20,
            unjudged: 1,
            later: true,
            kind: Kind::Regains,
            want: "every server of the tenant but u1",
        },
        Row {
            name: "form 3 with nothing left out",
            named: 20,
            judged: 20,
            unjudged: 0,
            later: false,
            kind: Kind::Regains,
            want: "every judged server of its scope",
        },
        Row {
            name: "form 4 at 9 servers, 9 left out",
            named: 9,
            judged: 18,
            unjudged: 0,
            later: false,
            kind: Kind::Regains,
            want: "9 servers",
        },
        Row {
            name: "form 4 and later",
            named: 9,
            judged: 20,
            unjudged: 1,
            later: true,
            kind: Kind::Regains,
            want: "9 servers and every server enrolled later",
        },
        Row {
            name: "form 4 for a may-regain line that form 3 would fit",
            named: 9,
            judged: 17,
            unjudged: 0,
            later: false,
            kind: Kind::MayRegain,
            want: "9 servers",
        },
        Row {
            name: "form 1 for the count headline",
            named: 20,
            judged: 20,
            unjudged: 0,
            later: true,
            kind: Kind::Count,
            want: "every server of the tenant",
        },
        Row {
            name: "form 4 for a count headline that form 3 would fit",
            named: 9,
            judged: 17,
            unjudged: 0,
            later: false,
            kind: Kind::Count,
            want: "9 servers",
        },
        Row {
            name: "form 4 for a count headline that names the unjudged server",
            named: 20,
            judged: 20,
            unjudged: 1,
            later: true,
            kind: Kind::Count,
            want: "20 servers and every server enrolled later",
        },
    ];

    /// The 4 forms of revocation.md, in the order that the first that fits is taken, at the boundaries of 8 and 9.
    #[test]
    fn a_line_names_its_servers_by_the_first_of_4_forms_that_fits() {
        let all = judged();
        for row in ROWS {
            let judged: Vec<&str> = all.iter().take(row.judged).map(String::as_str).collect();
            let unjudged = &["u1"][..row.unjudged];
            let (named, scope) = (
                &judged[..row.named],
                Scope {
                    judged: &judged,
                    unjudged,
                },
            );
            let reach = match row.kind {
                Kind::Regains => Reach::regains(named, row.later, scope),
                Kind::MayRegain => Reach::may_regain(named),
                Kind::Count => Reach::count(named, row.later, scope),
            };
            assert_eq!(reach.line().as_str(), row.want, "{}", row.name);
        }
    }

    /// A line that names a server outside its scope, as the owner room sentence does for a full server that the carry did
    /// not judge, has no form 3 even when it names as many servers as the scope holds, because form 3 would then say that
    /// it names every judged server. `decode` can't be made to reach this: with a server unjudged no tenant pair is
    /// carried, so each full server needs a pair of 40,000 entries of its own. They take about 5 MB (revocation.md,
    /// "What the owner's tool does") in the listed record and again in the pair's preimage and its record, so 2 full
    /// servers pass the request's limit of 16 MiB after the pair.
    #[test]
    fn a_line_that_names_a_server_outside_its_scope_has_no_form_3() {
        let all = judged();
        let judged: Vec<&str> = all.iter().take(9).map(String::as_str).collect();
        let named: Vec<&str> = judged[..8].iter().copied().chain(["u1"]).collect();
        let scope = Scope {
            judged: &judged,
            unjudged: &["u1"],
        };
        let reach = Reach::servers(&named, scope);
        assert_eq!(reach.line().as_str(), "9 servers");
    }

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
