//! What the 1 approval of a `sign-publish` says of the dropped keys' records (revocation.md, "What the owner's tool
//! does", its last paragraphs; signer.md, "The dropped keys' records"): the lines that lead the headlines, then the
//! listing of every listed record in the change, the row labelled "kept" that counts what the pairs keep, and 1 detail
//! row for each record.
//!
//! The headlines come in revocation.md's order. The floor's headline comes first when the request passes the floor
//! after the pair, then the count headline when more than 16 entries regain or may regain, then 1 line that joins the
//! headline of each such entry with `; `, then 1 line that joins with `; ` the "loses ... again" lines of the targets
//! that are agent or delegated records, which the count headline does not count. Each is 1 line, because every text of
//! a description is printable ASCII. The count of what the pairs keep is no form of revocation.md's, so it is a row of
//! the details and never a headline.
//!
//! A target gets 1 "loses ... again" line for each of its entries, however many retires name it, so those lines grow
//! with the entries of the targets and not with the retires. Their servers are where a retire that acted under head and
//! stops acting stops, less where a retire of the same target acts under next, so a line cannot be written until every
//! retire of its target is read, which [`Endings`] does first, 1 target at a time, so that it keeps the text of each
//! target's servers and never a list as long as the request's servers for each target. The lines come in the order in
//! which the records first name each target by such a retire, and the listing says them after that retire. A line
//! counts its servers against only the servers that its stopping retires judged, so every device writes the same text
//! from the same records. A server outside those judgements is one where nothing about the target changed. A retire in
//! a record that the caller does not list is never judged, so it takes no server out of a line, because a retire that
//! no listed record holds warns of more than lapses and never of less (signer.md).
//!
//! A description that would pass the floor is shortened when no pair keeps an entry or a retire (revocation.md, the
//! paragraph that begins "A description by the paragraph"). The size counts the lines of the headlines and the
//! listings, which hold step 3's reasons, in UTF-8 with each line ended by 1 LF. It leaves out the floor's headline,
//! the sentences of the dropped roles, which step 2 requires once for a change, the count of what the pairs keep, which
//! signer.md requires and the describer paragraphs do not, and the rows of details. A text that large is too much to
//! show, and with nothing carried the owner approves nothing in the listing, so the short form keeps what the owner
//! must see, the headlines of what gives access back as far as they fit and the count of what the pairs keep, and
//! replaces the listings and the rows by the count of the records. A change that carries something is described in
//! full at any size, because the owner approves each thing that it carries and can drop them all in 1 step when the
//! full text is too large, so its text can still grow past the floor.
//!
//! The size of a change that carries nothing is counted 1 sentence at a time: each sentence of a listing is written, its
//! length is added and the sentence is dropped. The retire sentences of a listing name every entry of their target, so
//! the listings grow with the retires times the entries of their targets and can outnumber the request, and what keeps
//! a request at the floor from making the helper hold them is that each sentence is dropped once it is counted. The
//! listings are written again only when the full form is chosen, and the line that joins the lines of room records
//! only when the short form has room for it. The headlines and the lines that the short form keeps grow with the
//! entries of the request alone, so they are built before the size is known.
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
//! of its entry's size at any number of servers; [`Namer`] words an entry in a headline; [`Headlines`] counts
//! the headlines for the count headline's tail; and [`retire_sentence`] names what a retire ends. This module keeps
//! what is the carry's own: the items and their status, the lead of the count headline, and the owner room.

use std::cell::OnceCell;
use std::collections::{BTreeSet, HashMap, HashSet};

use crate::KeyLine;
use crate::carry::{
    CarryCase, CarryInput, CarryReason, Counted, DroppedRecord, Held, Judge, Skip, Target, Verdict,
};
use crate::description::Detail;
use crate::headline::{Class, DropLine, KeyName, Line, Name};
use crate::names::RevocationScope;
use crate::policy::Doc;
use crate::refusal::Refusal;
use crate::revocation::{
    Entry, Headlines, HeldRole, Namer, Place, RETIRE_LEAD, Reach, Record, Scope, Shape,
    named_entry, retire_sentence,
};
use crate::show::{counted, grouped, joined, number};
use crate::text::{Text, escape};

/// The seconds of grace after an entry's `not_after` while it still counts (revocation.md, "Expiry and the clock").
const GRACE: i64 = 604_800;
/// The bytes after the pair that every helper takes (signer.md, "The batches"), and the size of a description past which
/// it is shortened when nothing is carried.
const FLOOR: usize = 16 << 20;
/// The entries of the coordinator's owner room of 1 server (revocation.md, "What is stored"). Go's describer reads the same
/// number from pkg/bundle's caps, and its `TestTheDecodersOwnerRoomIsBundles` holds this one to it.
const OWNER_ROOM: usize = 1_200;
/// What the change says when the policy drops a key that signs records and the request carries none of its records.
pub(super) const NO_RECORDS: &str = "This drops a key that signs records and carries none of its records, so its revocations, if it signed any, can stop reaching servers enrolled after this change and stop acting on admin access and in their retires.";

/// The texts that the dropped keys' records add to the publish's description.
pub(crate) struct Carried {
    /// The lines that come before the publish's own headline, in their order, each classed by what it does to access.
    pub(super) headlines: Vec<DropLine>,
    /// The sentences that the change lists after the policy's and the bundles'.
    pub(super) change: Vec<Text>,
    pub(super) details: Vec<Detail>,
}

/// What the describer reads: the carry's input and the plan that `carry::checked` held the pairs to, the pairs that carry
/// the plan's items, the names of the agents that the pair of check 5 ends, the context's clock, and the bytes of the
/// request's chunks after the pair.
pub(super) struct Request<'r, 'a> {
    pub(super) input: &'r CarryInput<'a>,
    pub(super) plan: &'r [DroppedRecord<'a>],
    pub(super) pairs: &'r [Record],
    pub(super) agents: &'r [&'a str],
    pub(super) now: i64,
    pub(super) bytes: Bytes,
}

impl Request<'_, '_> {
    /// Whether no pair keeps an entry or a retire, so that the owner approves nothing in the listing.
    fn carries_nothing(&self) -> bool {
        self.pairs
            .iter()
            .all(|pair| pair.add.is_empty() && pair.retire.is_empty())
    }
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
    /// Its place among its record's entries, or among its retires, counted from 0.
    at: usize,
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

    /// Whether it acts under next on every server enrolled later: it is of tenant scope, and a tenant pair keeps it or it
    /// acted under head and its case lapses it nowhere.
    fn stays_later(&self) -> bool {
        let tenant = self.record.held.record.scope == RevocationScope::Tenant;
        tenant && !self.later && (self.tenant_kept || self.acted())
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
///
/// # Errors
///
/// [`Refusal::Description`] for a name of a headline outside its grammar, which its reader refused already.
pub(super) fn describe(request: &Request<'_, '_>) -> Result<Carried, Refusal> {
    let describer = Describer::new(request);
    if request.input.records.is_empty() {
        return describer.without_records();
    }
    let records = describer.in_request_order();
    let endings = describer.endings()?;
    let mut headlines = Vec::new();
    let mut tally = Tally::default();
    let mut sums = Sums::default();
    let mut counts: Vec<(usize, usize)> = vec![(0, 0); request.input.change.dropped.len()];
    let carries_nothing = request.carries_nothing();
    for record in &records {
        let entries = describer.entries(record);
        let retires = describer.retires(record);
        sums.lapsing_retires += retires
            .iter()
            .filter(|retire| retire.item.gives_back())
            .count();
        let regains = entries
            .iter()
            .map(|(entry, item)| describer.headlines_of(entry, item, &mut tally))
            .collect::<Result<Vec<_>, _>>()?;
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
        if carries_nothing {
            sums.add(record, &entries, &retires, endings, describer.head())?;
        }
    }
    if carries_nothing {
        sums.count_room_lines(endings);
    }
    let roles = describer.dropped_roles();
    let room = describer.owner_room();
    let lead = Lead {
        flood: describer.flood(),
        count: tally
            .headlines
            .is_grouped()
            .then(|| describer.count_headline(&tally))
            .transpose()?,
        headlines: joined_giving(headlines),
    };
    let kept = describer.kept_row(&counts)?;
    // The size leaves out the floor's headline, the sentences of the dropped roles and the row of what the pairs
    // keep, and counts the listings, which hold the reasons that step 3 requires.
    let sizes = [
        lead.bytes(),
        sums.bytes(),
        bytes_of(room.iter().map(Text::as_str)),
    ];
    let size = sizes.into_iter().fold(0, usize::saturating_add);
    if carries_nothing && size > FLOOR {
        return describer.shortened(&records, &tally, &sums, lead, kept, roles);
    }
    let (listings, details) = describer.listed(&records)?;
    let lines = lead.into_lines().chain(losing(endings.room_line()));
    let mut change = listings;
    change.extend(roles);
    change.extend(room);
    Ok(Carried {
        headlines: lines.collect(),
        change,
        details: kept.into_iter().chain(details).collect(),
    })
}

/// The separator of the line that joins the headlines of a flood (revocation.md: "joined by `; `").
const JOIN: &str = "; ";
/// The full stop that ends that line, and each sentence of a listing that is a "loses ... again" line.
const STOP: &str = ".";

/// The bytes of `lines` as the floor counts a description: UTF-8, with each line ended by 1 LF.
fn bytes_of<'t>(lines: impl IntoIterator<Item = &'t str>) -> usize {
    lines.into_iter().map(|line| line.len() + 1).sum()
}

/// The lines of the full form that come first and that the short form keeps, each built once because the size and the
/// form that is chosen both read them.
struct Lead {
    flood: Option<Line>,
    /// The count headline, built only past 16 headlines, where the full form shows it.
    count: Option<DropLine>,
    /// The line that joins the headlines of entries.
    headlines: Option<DropLine>,
}

impl Lead {
    /// The bytes that the size of a description counts of these lines, which leave out the floor's headline.
    fn bytes(&self) -> usize {
        bytes_of(
            self.count
                .iter()
                .chain(&self.headlines)
                .map(DropLine::as_str),
        )
    }

    /// The lines with their classes: the count headline and the line of entries widen, because each counts or names
    /// an entry that regains or may regain access (step 4 for "may"), and the floor's headline names no change of
    /// access.
    fn into_lines(self) -> impl Iterator<Item = DropLine> {
        let floor = self.flood.map(|line| DropLine::new(Class::Neutral, line));
        floor.into_iter().chain(self.count).chain(self.headlines)
    }
}

/// How a headline of an entry that gives access back says it, as the batch lists it and as the OS prompt's reason leads
/// with it, which is a verb phrase after "Tilism Access is trying to".
struct Verb {
    listed: &'static str,
    reason: &'static str,
}

/// An entry that acted under head and lapses.
const REGAINS: Verb = Verb {
    listed: " regains ",
    reason: " regain ",
};

/// An entry on servers that the carry did not judge, which may give access back, so the reason says "possibly".
const MAY_REGAIN: Verb = Verb {
    listed: " may regain ",
    reason: " possibly regain ",
};

/// The headline of 1 entry that gives access back, in both of its forms.
struct Giving {
    listed: Line,
    reason: Line,
}

impl Giving {
    /// "<who><verb> <what> on <reach><end>", and as the reason "let <who> ... <end>".
    fn of(verb: &Verb, who: &Line, what: &Line, reach: &Line, end: &'static str) -> Self {
        let form = |lead, verb| {
            Line::join([
                lead,
                who.clone(),
                Line::fixed(verb),
                what.clone(),
                Line::fixed(" on "),
                reach.clone(),
                Line::fixed(end),
            ])
        };
        Self {
            listed: form(Line::fixed(""), verb.listed),
            reason: form(Line::fixed("let "), verb.reason),
        }
    }
}

/// The line of "loses ... again" lines, which narrows: each retire that it names gave access back under head and stops
/// acting, so its target's revocations act again.
fn losing(line: Option<Line>) -> Option<DropLine> {
    line.map(|line| DropLine::new(Class::Narrows, line))
}

/// `headlines` as 1 line, joined by [`JOIN`] and ended by 1 full stop, so that a flood of them stays 1 line, or `None`
/// when there are none.
fn joined_line(headlines: Vec<Line>) -> Option<Line> {
    (!headlines.is_empty()).then(|| Line::join([Line::joined(JOIN, headlines), Line::fixed(STOP)]))
}

/// The [`joined_line`] of the headlines of entries that give access back, which leads the reason with the first
/// headline's verb phrase, because a reason names 1 change.
fn joined_giving(headlines: Vec<Giving>) -> Option<DropLine> {
    let reason = headlines.first()?.reason.clone();
    let listed = headlines.into_iter().map(|giving| giving.listed).collect();
    Some(DropLine::giving(joined_line(listed)?, reason))
}

/// Whether the short form keeps the line of headlines and the line of room lines: the `required` bytes of the lines that
/// it always keeps and these 2 together stay within the floor, each counted as the size of the full description counts
/// it.
fn fits(required: usize, headlines: usize, freed: &Joined) -> bool {
    let optional = headlines.saturating_add(freed.bytes());
    required.saturating_add(optional) <= FLOOR
}

/// What the lines that [`joined_line`] would join add up to, counted and never held.
#[derive(Default)]
struct Joined {
    lines: usize,
    bytes: usize,
}

impl Joined {
    fn add(&mut self, bytes: usize) {
        self.lines += 1;
        self.bytes = self.bytes.saturating_add(bytes);
    }

    /// The bytes of the line that [`joined_line`] writes of them, as the floor counts it, or 0 when there are none.
    fn bytes(&self) -> usize {
        if self.lines == 0 {
            return 0;
        }
        let joins = JOIN.len() * (self.lines - 1);
        let ends = STOP.len() + 1;
        self.bytes.saturating_add(joins).saturating_add(ends)
    }
}

/// What the loop over the listed records adds up for the decision to shorten.
#[derive(Default)]
struct Sums {
    /// The bytes of the listings, which the size counts.
    listings: usize,
    /// The "loses ... again" lines of targets that are room records, which the size counts as the 1 line that joins them.
    freed: Joined,
    /// The retires that acted under head and stop acting, which the short form counts.
    lapsing_retires: usize,
}

impl Sums {
    /// Adds the listing of `record`, which [`listing_bytes`] counts 1 sentence at a time.
    fn add<'a>(
        &mut self,
        record: &DroppedRecord<'a>,
        entries: &[(&'a Entry, Item<'_, 'a>)],
        retires: &[Retire<'_, 'a>],
        endings: &Endings<'_>,
        head: &Doc,
    ) -> Result<(), Refusal> {
        let listing = listing_bytes(record, entries, retires, endings, head)?;
        self.listings = self.listings.saturating_add(listing);
        Ok(())
    }

    /// Adds the line that joins the lines of room records, counted 1 line at a time as [`Endings::room_line`] writes them.
    fn count_room_lines(&mut self, endings: &Endings<'_>) {
        for line in endings.room_lines() {
            self.freed.add(line.as_str().len());
        }
    }

    /// The bytes that the size of a full description counts of what these sums hold.
    fn bytes(&self) -> usize {
        self.listings.saturating_add(self.freed.bytes())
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
    /// How every headline and "loses ... again" line names an entry, by head and by its place in the request.
    namer: Namer<'a>,
    /// The judges of next's documents, by server, for the records of case 2, whose entries lapse by next's needs.
    next: HashMap<&'a str, Judge<'a>>,
    /// What the retires of every listed record say of each target, read on first use, or the refusal of a name that
    /// their lines would hold.
    endings: OnceCell<Result<Endings<'a>, Refusal>>,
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
                .clone()
                .enumerate()
                .map(|(at, held)| (held.id.as_str(), at))
                .collect(),
            namer: Namer::new(
                Some(request.input.change.head),
                records.map(|held| &held.record),
            ),
            next: next
                .filter_map(|server| Some((server.name, Judge::of_grants(server.next?))))
                .collect(),
            endings: OnceCell::new(),
        }
    }

    /// What the retires of the listed records say of each target they name. Every line of the form "<who> loses <what>
    /// again on <servers>" is written from it.
    ///
    /// The retires of 1 target are found by place first, and each target is then read on its own: its retires are
    /// judged again 1 at a time and folded into its servers, which are dropped once its lines are built. A target keeps
    /// its lines, each within a constant of its entry's size, and nothing that grows with the servers, because a request
    /// of 10,000 retires of 10,000 targets at 4,096 servers would otherwise hold their server lists for the whole
    /// description.
    ///
    /// # Errors
    ///
    /// [`Refusal::Description`] for a server or a principal outside its grammar, which its reader refused already.
    fn endings(&self) -> Result<&Endings<'a>, Refusal> {
        let endings = self.endings.get_or_init(|| {
            let mut supports = HashMap::new();
            let mut ends = Vec::new();
            for (id, (target, sources)) in self.retires_by_target() {
                let mut reading = Reading::new(target);
                for Source { record, at } in sources {
                    let judges = supports
                        .entry(record.held.id.as_str())
                        .or_insert_with(|| self.case_2_judges(record));
                    let retire = self.retire_at(record, judges.as_deref(), at);
                    reading.take(record, at, &retire.item);
                }
                let place = self.record_place(target);
                if let Some(ending) = reading.finish(self.request.now, &self.namer, place)? {
                    ends.push((id, ending));
                }
            }
            Ok(Endings::new(ends, |ending| {
                let (record, at) = ending.first;
                (self.position.get(record).copied(), at)
            }))
        });
        endings.as_ref().map_err(Clone::clone)
    }

    /// The retires of the listed records that name a record of the request, by place and grouped by target.
    fn retires_by_target(&self) -> HashMap<&'a str, (&'a Held, Vec<Source<'r, 'a>>)> {
        group_by_target(&self.in_request_order(), &self.by_id)
    }

    /// The listed records in the order of their entries in the request (revocation.md: "in the order of the records as
    /// the caller supplies them").
    fn in_request_order(&self) -> Vec<&'r DroppedRecord<'a>> {
        let mut records: Vec<&DroppedRecord> = self.request.plan.iter().collect();
        records.sort_by_key(|record| self.position.get(record.held.id.as_str()).copied());
        records
    }

    /// The verified policy head, which names every key of the description.
    const fn head(&self) -> &'a Doc {
        self.request.input.change.head
    }

    /// The place of `held`'s entry in the request, which the names of its entries count from (signer.md, "Approval
    /// headlines"). `held` is a record of the input, as every listed record and every retire's target is, and the input
    /// holds no ID twice (`carry::plan` refuses one), so `position` holds it.
    fn record_place(&self, held: &Held) -> usize {
        self.position[held.id.as_str()]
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
        let entries = record
            .held
            .record
            .add
            .iter()
            .zip(&record.entries)
            .enumerate();
        entries
            .map(|(at, (entry, verdict))| {
                let lapses = lapses_by_case(judges.as_deref(), |at| {
                    at.counted.signers < at.judge.need(&entry.shape)
                });
                let target = Target::of(&entry.shape);
                let item = self.item(record, at, verdict, &target, lapses.as_ref());
                let expired = !counts(self.request.now, &entry.shape);
                (entry, Item { expired, ..item })
            })
            .filter(|(_, item)| !item.expired || item.is_kept())
            .collect()
    }

    /// The retires of `record`, each with the ID that it names and its target when the request holds it.
    fn retires(&self, record: &'r DroppedRecord<'a>) -> Vec<Retire<'r, 'a>> {
        let judges = self.case_2_judges(record);
        let retires = record.held.record.retire.len().min(record.retires.len());
        (0..retires)
            .map(|at| self.retire_at(record, judges.as_deref(), at))
            .collect()
    }

    /// The retire at place `at` of `record`, whose `judges` are [`Describer::case_2_judges`] of the record. The place
    /// must be that of a retire that the plan holds a verdict of.
    fn retire_at(
        &self,
        record: &'r DroppedRecord<'a>,
        judges: Option<&[Support<'_, 'a>]>,
        at: usize,
    ) -> Retire<'r, 'a> {
        let id = record.held.record.retire[at].as_str();
        let target = self.by_id.get(id).copied();
        let price = |judge: &Judge| {
            let entries = target.map_or(&[][..], |target| &target.record.add[..]);
            entries
                .iter()
                .map(|entry| judge.need(&entry.shape))
                .fold(1, usize::max)
        };
        let lapses = lapses_by_case(judges, |support| {
            retire_lapses(support.counted, price(support.judge))
        });
        Retire {
            id,
            target,
            item: self.item(
                record,
                at,
                &record.retires[at].verdict,
                &Target::Retire(id),
                lapses.as_ref(),
            ),
        }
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

    /// The item at place `at` among the entries or the retires of `record`, whose verdict is `verdict`.
    fn item(
        &self,
        record: &'r DroppedRecord<'a>,
        at: usize,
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
            at,
            verdict,
            later: tenant && !verdict.acted_on.is_empty() && !tenant_kept && lapses_somewhere,
            kept,
            tenant_kept,
            lapses,
            expired: false,
        }
    }

    /// The count headline of revocation.md: how many headlines follow, what they name, where, and who signed them.
    fn count_headline(&self, tally: &Tally<'a>) -> Result<DropLine, Refusal> {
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
        let line = Line::join([
            Line::number(tally.headlines.count()),
            Line::fixed(only),
            self.signers_line(&tally.keys)?,
            Line::fixed(" signed stop when this takes effect"),
            tally.headlines.giving_back(scope)?,
        ]);
        let reason = Line::join([Line::fixed("let "), line.clone()]);
        Ok(DropLine::giving(line, reason))
    }

    /// The dropped keys `keys` as the count headline and the short form's line of records name them: each as head
    /// holds it ([`KeyName`]), joined by " or ".
    ///
    /// # Errors
    ///
    /// [`Refusal::Description`] for a name of head outside its grammar, which its reader refused already.
    fn signers_line(&self, keys: &[&'a KeyLine]) -> Result<Line, Refusal> {
        let head = Some(self.request.input.change.head);
        let names = keys
            .iter()
            .map(|key| KeyName::of(key, head).map(|name| Line::key(&name)))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Line::joined(" or ", names))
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
    fn headlines_of(
        &self,
        entry: &'a Entry,
        item: &Item<'r, 'a>,
        tally: &mut Tally<'a>,
    ) -> Result<Vec<Giving>, Refusal> {
        let mut headlines = Vec::new();
        if item.expired {
            return Ok(headlines);
        }
        let place = Place {
            record: self.record_place(item.record.held),
            entry: item.at,
        };
        let (who, what) = self.namer.who_and_what(&entry.shape, place)?;
        let shape = &entry.shape;
        if item.gives_back() {
            let reach = item.reach().line()?;
            headlines.push(Giving::of(
                &REGAINS,
                &who,
                &what,
                &reach,
                " when this takes effect",
            ));
            self.note(tally, shape, &item.lapses, item.later, item.record);
        }
        let unjudged = &item.record.unjudged;
        if !unjudged.is_empty() {
            let reach = Reach::may_regain(unjudged).line()?;
            headlines.push(Giving::of(&MAY_REGAIN, &who, &what, &reach, ""));
            self.note(tally, shape, unjudged, false, item.record);
        }
        Ok(headlines)
    }

    /// Takes the headline of an entry's line into `tally`: what it names, where, and which dropped keys signed its record.
    fn note(
        &self,
        tally: &mut Tally<'a>,
        shape: &'a Shape,
        named: &[&'a str],
        later: bool,
        record: &DroppedRecord<'a>,
    ) {
        tally.headlines.note(shape, named, later);
        self.add_signers(&mut tally.keys, record.held);
        tally.below_need |= record.case == CarryCase::BelowNeed;
    }

    /// Adds to `keys` each dropped key of `held`'s role among its signers that `keys` lacks, in the order of its
    /// signatures.
    fn add_signers(&self, keys: &mut Vec<&'a KeyLine>, held: &'a Held) {
        for key in self.dropped_signers(held) {
            if !keys.iter().any(|seen| seen.wire() == key.wire()) {
                keys.push(key);
            }
        }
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

    /// The row labelled "kept": "It keeps N revocations of <key>, M lapse." with 1 clause for each dropped key that
    /// signed a listed record, by the first dropped key that signed each, and "and ends the certificates of the removed
    /// keys of N agents (<names>)" after them when the request holds the pair of the agents whose keys the change
    /// removes. signer.md ("The dropped keys' records") has the 1 approval count it at any size, and it is no form of
    /// revocation.md's headlines, so it is a row of the details (signer.md, "Approval headlines", item 1), which both
    /// forms keep.
    ///
    /// # Errors
    ///
    /// [`Refusal::Description`] for a name of the stored policy outside its grammar, which its reader refused already.
    fn kept_row(&self, counts: &[(usize, usize)]) -> Result<Option<Detail>, Refusal> {
        let dropped = &self.request.input.change.dropped;
        let head = self.request.input.change.head;
        let clauses = dropped
            .iter()
            .zip(counts)
            .filter(|(_, (kept, lapse))| kept + lapse > 0);
        let clauses = clauses
            .map(|(dropped, (kept, lapse))| {
                Ok(Line::join([
                    Line::fixed("keeps "),
                    Line::counted(*kept, "revocation", "revocations"),
                    Line::fixed(" of "),
                    Line::key(&KeyName::of(dropped.key, Some(head))?),
                    Line::fixed(", "),
                    Line::number(*lapse),
                    Line::fixed(if *lapse == 1 { " lapses" } else { " lapse" }),
                ]))
            })
            .collect::<Result<Vec<_>, Refusal>>()?;
        let keeps = (!clauses.is_empty()).then(|| Line::joined("; it ", clauses));
        let body = match (keeps, self.ends_agents()?) {
            (Some(keeps), Some(ends)) => Line::join([keeps, Line::fixed(" and "), ends]),
            (Some(only), None) | (None, Some(only)) => only,
            (None, None) => return Ok(None),
        };
        let sentence = Line::join([Line::fixed("It "), body, Line::fixed(".")]);
        Ok(Some(Detail::labelled("kept", sentence.text())))
    }

    /// "ends the certificates of the removed keys of N agents (<names>)", for the agents whose keys the pair of check 5
    /// ends, or `None` when the request holds no such pair. Each name passed the grammar of an agent's name.
    fn ends_agents(&self) -> Result<Option<Line>, Refusal> {
        let agents = self.request.agents;
        if agents.is_empty() {
            return Ok(None);
        }
        let names = agents
            .iter()
            .map(|agent| Name::agent(agent).map(|name| Line::name(&name)))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Some(Line::join([
            Line::fixed("ends the certificates of the removed keys of "),
            Line::counted(agents.len(), "agent", "agents"),
            Line::fixed(" ("),
            Line::joined(", ", names),
            Line::fixed(")"),
        ])))
    }

    /// The description of a request that carries none of the dropped keys' records, whose only pair is then the pair of
    /// the agents' removed keys: what the change says when it carries none, and the agents that the pair ends.
    fn without_records(&self) -> Result<Carried, Refusal> {
        Ok(Carried {
            headlines: Vec::new(),
            change: vec![Text::fixed(NO_RECORDS)],
            details: self.kept_row(&[])?.into_iter().collect(),
        })
    }

    /// The description of a change that carries nothing, when the full one passes the floor, in revocation.md's order:
    /// the floor's headline, the count headline when there is at least 1 headline, even at 16 or fewer, the 2 lines of
    /// headlines, only if they and the other lines fit within the floor, the count of the records left out, the lines of
    /// the cases, and then the sentences of the dropped roles, which step 2 requires once for a change. The row of what
    /// the pairs keep stays, because signer.md, "The dropped keys' records", requires the 1 approval to show it,
    /// whatever its size. The listings, their step 3 reasons and the other rows of details give way to the count of the
    /// records, because a device's own form of the list shows only with the full description. The fit counts what the
    /// size of the full description counts, so it leaves out the floor's headline, the sentences of the dropped roles and
    /// the row of what the pairs keep. The owner room sentence is never there, because it needs `OWNER_ROOM` carried
    /// entries and the short form carries none.
    fn shortened(
        &self,
        records: &[&'r DroppedRecord<'a>],
        tally: &Tally<'a>,
        sums: &Sums,
        lead: Lead,
        kept: Option<Detail>,
        roles: Vec<Text>,
    ) -> Result<Carried, Refusal> {
        let mut count = lead.count;
        if count.is_none() && tally.headlines.count() > 0 {
            count = Some(self.count_headline(tally)?);
        }
        let unlisted = self.unlisted(records, sums.lapsing_retires)?;
        let mut cases = case_lines(records);
        let required = bytes_of(count.iter().map(DropLine::as_str))
            + bytes_of([unlisted.as_str()])
            + bytes_of(cases.iter().map(Text::as_str));
        let headline_bytes = bytes_of(lead.headlines.iter().map(DropLine::as_str));
        let (headlines, freed) = if fits(required, headline_bytes, &sums.freed) {
            (lead.headlines, self.endings()?.room_line())
        } else {
            (None, None)
        };
        let lead = Lead {
            flood: lead.flood,
            count,
            headlines,
        };
        // The count of the records left out says that their retires stop acting, which narrows, and its entries are
        // in the count headline, which widens.
        let unlisted = DropLine::new(Class::Narrows, unlisted);
        let lines = lead.into_lines().chain(losing(freed)).chain([unlisted]);
        cases.extend(roles);
        Ok(Carried {
            headlines: lines.collect(),
            change: cases,
            details: kept.into_iter().collect(),
        })
    }

    /// The listing and the row of details of each of `records`, which only the full form shows.
    fn listed(
        &self,
        records: &[&'r DroppedRecord<'a>],
    ) -> Result<(Vec<Text>, Vec<Detail>), Refusal> {
        let mut listings = Vec::new();
        let mut details = Vec::new();
        let endings = self.endings()?;
        for record in records {
            let entries = self.entries(record);
            let retires = self.retires(record);
            listings.push(listing(record, &entries, &retires, endings, self.head())?);
            details.push(detail(record, entries.len(), retires.len()));
        }
        Ok((listings, details))
    }

    /// "<R> records that <key> signed are not listed, and <T> of their retires stop acting when this takes effect": the
    /// count of the listed records, the dropped keys that signed any of them as the count headline names them, and the
    /// count of their retires that acted under head and stop acting, each once.
    ///
    /// # Errors
    ///
    /// [`Refusal::Description`] for a name of head outside its grammar, which its reader refused already.
    fn unlisted(
        &self,
        records: &[&DroppedRecord<'a>],
        lapsing_retires: usize,
    ) -> Result<Line, Refusal> {
        let mut keys = Vec::new();
        for record in records {
            self.add_signers(&mut keys, record.held);
        }
        Ok(Line::join([
            Line::number(records.len()),
            Line::fixed(" records that "),
            self.signers_line(&keys)?,
            Line::fixed(" signed are not listed, and "),
            Line::number(lapsing_retires),
            Line::fixed(" of their retires stop acting when this takes effect"),
        ]))
    }

    /// The floor's headline, when the request's chunks after the pair pass 16,777,216 bytes without the narrowing key's
    /// records and the pairs that carry only their items.
    fn flood(&self) -> Option<Line> {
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
            Line::fixed(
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

    /// The sentence of revocation.md's owner room, when the pairs carry `OWNER_ROOM` entries or more for 1 server.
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
                Reach::servers(&full, scope).text(),
                Text::fixed(" reach "),
                number(grouped(OWNER_ROOM)),
                Text::fixed(", which fills the owner room there, so later owner records there are refused with Cap."),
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

/// The listing of 1 record, which [`for_each_sentence`] says, joined by 1 space.
fn listing<'a>(
    record: &DroppedRecord<'a>,
    entries: &[(&'a Entry, Item<'_, 'a>)],
    retires: &[Retire<'_, 'a>],
    endings: &Endings<'_>,
    head: &Doc,
) -> Result<Text, Refusal> {
    let mut sentences = Vec::new();
    let push = |sentence| sentences.push(sentence);
    for_each_sentence(record, entries, retires, endings, head, push)?;
    Ok(joined(" ", sentences))
}

/// The bytes of the listing of 1 record as the floor counts them. Each sentence is counted as it is written and then
/// dropped, so that a listing, which can outnumber the request, is never held. A sentence counts the 1 byte after it,
/// which is the space that joins it to the next or the LF that ends the listing.
fn listing_bytes<'a>(
    record: &DroppedRecord<'a>,
    entries: &[(&'a Entry, Item<'_, 'a>)],
    retires: &[Retire<'_, 'a>],
    endings: &Endings<'_>,
    head: &Doc,
) -> Result<usize, Refusal> {
    let mut bytes: usize = 0;
    let add = |sentence: Text| bytes = bytes.saturating_add(sentence.as_str().len() + 1);
    for_each_sentence(record, entries, retires, endings, head, add)?;
    Ok(bytes)
}

/// Hands `each` the sentences of the listing of 1 record, in order: its ID, its case and what the case does, then each
/// entry that still counts at the request's clock and each retire, with the lines of the retire's target after the first
/// retire that gives it back, then 1 line for each retire that makes step 1 skip it, which names the servers where it
/// does, with every key named by `head` as well as shown in full. The text of a listing and its size both come from
/// these sentences, so they cannot disagree.
///
/// The retire sentences name every entry of their target, so a listing grows with the retires times the entries of
/// their targets and can outnumber the request. What bounds the memory is that `each` drops every sentence it counts.
fn for_each_sentence<'a>(
    record: &DroppedRecord<'a>,
    entries: &[(&'a Entry, Item<'_, 'a>)],
    retires: &[Retire<'_, 'a>],
    endings: &Endings<'_>,
    head: &Doc,
    mut each: impl FnMut(Text),
) -> Result<(), Refusal> {
    each(Text::join([
        Text::fixed("The dropped key's record "),
        escape(&record.held.id),
        Text::fixed(case_text(record.case)),
    ]));
    for (entry, item) in entries {
        each(Text::join([
            Text::fixed("An entry revokes "),
            named_entry(entry, Some(head))?,
            Text::fixed(". It"),
            status(item),
            Text::fixed("."),
        ]));
    }
    for (at, retire) in retires.iter().enumerate() {
        let item = &retire.item;
        // The carry lists a retire whose target the coordinator does not serve, and names it by its ID alone.
        let sentence = retire.target.map_or_else(
            || {
                Ok(Text::join([
                    Text::fixed(RETIRE_LEAD),
                    escape(retire.id),
                    Text::fixed(", which the coordinator does not serve."),
                ]))
            },
            |target| retire_sentence(retire.id, target, Some(head)),
        )?;
        each(Text::join([
            sentence,
            Text::fixed(" It"),
            status(item),
            Text::fixed("."),
        ]));
        let lines = endings.lines_after(record, at, retire);
        for line in lines.into_iter().flatten() {
            each(Text::join([line.text(), Text::fixed(STOP)]));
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
        each(Text::join([
            Text::fixed("It is skipped on "),
            judged_reach(record, &servers).text(),
            Text::fixed(", where "),
            by,
            Text::fixed("."),
        ]));
    }
    Ok(())
}

/// What each case that a listed record is in does to what lapses, as 1 line for each, in the order of revocation.md,
/// "The 2 cases".
fn case_lines(records: &[&DroppedRecord<'_>]) -> Vec<Text> {
    let mut lines = Vec::new();
    for case in [CarryCase::NoSigner, CarryCase::BelowNeed] {
        if records.iter().any(|record| record.case == case) {
            lines.push(Text::join([
                Text::fixed("A dropped key's record"),
                Text::fixed(case_text(case)),
            ]));
        }
    }
    lines
}

/// The place of 1 retire among the listed records: the record that holds it and its position among that record's retires.
struct Source<'r, 'a> {
    record: &'r DroppedRecord<'a>,
    at: usize,
}

/// The place of each retire of `records` that names a record in `by_id`, grouped by the ID of its target with the target,
/// each group in the order of `records`. A place is a reference and an index, so the groups grow with the retires and
/// not with the servers that the retires name.
fn group_by_target<'r, 'a>(
    records: &[&'r DroppedRecord<'a>],
    by_id: &HashMap<&'a str, &'a Held>,
) -> HashMap<&'a str, (&'a Held, Vec<Source<'r, 'a>>)> {
    let mut targets = HashMap::new();
    for &record in records {
        let held: &'a Held = record.held;
        for (at, (id, _)) in held.record.retire.iter().zip(&record.retires).enumerate() {
            if let Some(&target) = by_id.get(id.as_str()) {
                let (_, sources) = targets
                    .entry(id.as_str())
                    .or_insert_with(|| (target, Vec::new()));
                sources.push(Source { record, at });
            }
        }
    }
    targets
}

/// What all the retires of listed records that name 1 target say of it, as they are read 1 at a time (revocation.md,
/// "What the owner's tool does", the paragraph that begins "Each entry of a target"). A retire that acted under head
/// and stops acting gives the target's entries back where it stops, and a retire that still acts under next takes those
/// servers out, so the servers of the target's lines depend on every retire of the target and are known only when the
/// last is read.
///
/// Its server lists are as long as the request's servers, so a reading lives for 1 target only, and [`Reading::finish`]
/// keeps the text of the servers that the lines name.
struct Reading<'a> {
    target: &'a Held,
    /// The record and the place among its retires of the first retire that acted under head and stops acting, which is
    /// where the listing says the lines and which fixes their order. `None` while no such retire is read.
    first: Option<(&'a str, usize)>,
    /// The servers where such a retire stops, and whether it also stops on every server enrolled later, which takes the
    /// target to be of tenant scope as well.
    stops: Vec<&'a str>,
    later: bool,
    /// The servers where any retire of the target acts under next, and whether one also acts on every server enrolled
    /// later.
    stays: Vec<&'a str>,
    stays_later: bool,
    /// The servers that the records of the stopping retires judged and did not, which the line tells its servers against.
    judged: Vec<&'a str>,
    unjudged: Vec<&'a str>,
}

/// Adds the servers `more` to `into`, each list in name order, leaving each server once and the result in name order. It
/// merges the 2 lists, so it takes time linear in their length, which a retire's servers need at 4,096 servers.
fn extend_sorted<'a>(into: &mut Vec<&'a str>, more: &[&'a str]) {
    let mut old = into.iter().copied().peekable();
    let mut new = more.iter().copied().peekable();
    let mut union = Vec::with_capacity(into.len() + more.len());
    while let (Some(&x), Some(&y)) = (old.peek(), new.peek()) {
        let first = x.min(y);
        union.push(first);
        if x == first {
            old.next();
        }
        if y == first {
            new.next();
        }
    }
    union.extend(old.chain(new));
    *into = union;
}

/// The servers of `all` that `left` does not hold, in name order, where both are in name order.
fn without<'a>(all: &[&'a str], left: &[&str]) -> Vec<&'a str> {
    let mut left = left.iter().peekable();
    let mut kept = Vec::new();
    for &server in all {
        while left.next_if(|other| **other < server).is_some() {}
        if left.peek().is_none_or(|other| **other != server) {
            kept.push(server);
        }
    }
    kept
}

impl<'a> Reading<'a> {
    const fn new(target: &'a Held) -> Self {
        Self {
            target,
            first: None,
            stops: Vec::new(),
            later: false,
            stays: Vec::new(),
            stays_later: false,
            judged: Vec::new(),
            unjudged: Vec::new(),
        }
    }

    /// Takes in the retire at place `at` of `record`, whose item is `item`, which names the target.
    fn take(&mut self, record: &DroppedRecord<'a>, at: usize, item: &Item<'_, 'a>) {
        let acted = &item.verdict.acted_on;
        extend_sorted(&mut self.stays, &without(acted, &item.lapses));
        self.stays_later |= item.stays_later();
        if !item.gives_back() {
            return;
        }
        let held: &'a Held = record.held;
        if self.first.is_none() {
            self.first = Some((held.id.as_str(), at));
        }
        extend_sorted(&mut self.stops, &item.lapses);
        self.later |= item.later && self.target.record.scope == RevocationScope::Tenant;
        extend_sorted(&mut self.judged, &record.judged);
        extend_sorted(&mut self.unjudged, &record.unjudged);
    }

    /// The [`Ending`] of the target once all its retires are taken in: its lines name the servers where a stopping retire
    /// stops, and every server enrolled later when a stopping retire and the target are of tenant scope, less those where
    /// a retire of the target acts under next. `None` when no retire stops or that leaves no server, since a line names
    /// at least 1 server.
    ///
    /// The lines are written here, 1 for each entry that still counts at the clock `now`, so that the servers are
    /// dropped once they are worded. `namer` names each entry, and `record` is the target's place in the request.
    ///
    /// # Errors
    ///
    /// [`Refusal::Description`] for a server or a principal outside its grammar, which its reader refused already.
    fn finish(
        &self,
        now: i64,
        namer: &Namer<'_>,
        record: usize,
    ) -> Result<Option<Ending<'a>>, Refusal> {
        let Some(first) = self.first else {
            return Ok(None);
        };
        let servers = without(&self.stops, &self.stays);
        let later = self.later && !self.stays_later;
        if servers.is_empty() && !later {
            return Ok(None);
        }
        let scope = Scope {
            judged: &self.judged,
            unjudged: &self.unjudged,
        };
        let on = Reach::regains(&servers, later, scope).line()?;
        let lines = self
            .target
            .record
            .add
            .iter()
            .enumerate()
            .filter(|(_, entry)| counts(now, &entry.shape))
            .map(|(entry, added)| {
                let (who, what) = namer.who_and_what(&added.shape, Place { record, entry })?;
                Ok(Line::join([
                    who,
                    Line::fixed(" loses "),
                    what,
                    Line::fixed(" again on "),
                    on.clone(),
                ]))
            })
            .collect::<Result<Vec<_>, Refusal>>()?;
        Ok(Some(Ending {
            target: self.target,
            first,
            lines,
        }))
    }
}

/// What the retires of a target say of the servers of its lines: the record and the place among its retires of the first
/// that stops acting, which is where the listing says the lines, and the lines of the form "<who> loses <what> again on
/// <servers>", with no full stop, 1 for each entry that still counts. The servers are the same for each entry of the
/// target, so its lines share them.
struct Ending<'a> {
    target: &'a Held,
    first: (&'a str, usize),
    lines: Vec<Line>,
}

impl Ending<'_> {
    /// Whether the target is a record of an agent or a delegation. A retire of one frees the room of a dropped key's
    /// records at the coordinator (revocation.md, "The agent and delegated rooms"), so when it lapses the owner has to
    /// see it among the headlines and sign it again, which a retire of any other record does not need.
    fn is_room_record(&self) -> bool {
        matches!(
            self.target.record.role,
            HeldRole::Agent | HeldRole::Delegated(_)
        )
    }
}

/// The [`Ending`] of each target that has lines to write.
struct Endings<'a> {
    by_target: HashMap<&'a str, Ending<'a>>,
    /// The targets, in the order in which the records first name them by a retire that acted under head and stops acting,
    /// and so in the order of their lines (revocation.md, the same paragraph).
    order: Vec<&'a str>,
}

impl<'a> Endings<'a> {
    /// Holds `ends`, each with the ID of its target, ordered by `place` of the first retire of each.
    fn new<P: Ord>(mut ends: Vec<(&'a str, Ending<'a>)>, place: impl Fn(&Ending<'a>) -> P) -> Self {
        ends.sort_by_cached_key(|(_, ending)| place(ending));
        Self {
            order: ends.iter().map(|(id, _)| *id).collect(),
            by_target: ends.into_iter().collect(),
        }
    }

    /// The lines of `retire`'s target when `retire`, at place `at` of `record`, is the first retire that acted under head
    /// and stops acting to name it, which is where the listing says them.
    fn lines_after(
        &self,
        record: &DroppedRecord<'_>,
        at: usize,
        retire: &Retire<'_, '_>,
    ) -> Option<&[Line]> {
        let ending = self.by_target.get(retire.id)?;
        let here = ending.first == (record.held.id.as_str(), at);
        here.then_some(&ending.lines[..])
    }

    /// The lines of the targets that are agent or delegated records, which are also headlines, in their order.
    fn room_lines(&self) -> impl Iterator<Item = &Line> + '_ {
        let endings = self.order.iter().filter_map(|id| self.by_target.get(id));
        let room = endings.filter(|ending| ending.is_room_record());
        room.flat_map(|ending| &ending.lines)
    }

    /// The line that joins [`Endings::room_lines`], or `None` when there are none. It is written only when the form that
    /// is chosen shows it.
    fn room_line(&self) -> Option<Line> {
        joined_line(self.room_lines().cloned().collect())
    }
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
            judged_reach(item.record, &item.kept).text(),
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
            judged_reach(item.record, &item.verdict.acted_on).text(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::carry::RetireVerdict;

    /// The reason follows "Tilism Access is trying to", so it is a verb phrase, and the batch's list keeps its statement.
    #[test]
    fn a_headline_that_gives_access_back_leads_the_reason_as_a_verb_phrase() {
        let who = Line::fixed("the key K");
        let what = Line::fixed("every login it gives");
        let web1 = Line::fixed("web1");
        let rows = [
            (
                "an entry that lapses",
                Giving::of(&REGAINS, &who, &what, &web1, " when this takes effect"),
                "the key K regains every login it gives on web1 when this takes effect",
                "let the key K regain every login it gives on web1 when this takes effect",
            ),
            (
                "an entry on a server that was not judged",
                Giving::of(&MAY_REGAIN, &who, &what, &web1, ""),
                "the key K may regain every login it gives on web1",
                "let the key K possibly regain every login it gives on web1",
            ),
        ];
        for (name, giving, listed, reason) in rows {
            assert_eq!(giving.listed.as_str(), listed, "{name}");
            assert_eq!(giving.reason.as_str(), reason, "{name}");
        }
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

    /// The line that joins the room lines is counted from their lengths and written only when the short form has room
    /// for it, so the count must be the size of the line that [`joined_line`] writes, or the fit would be judged by
    /// bytes that the description never shows.
    #[test]
    fn lines_counted_by_their_lengths_have_the_size_of_the_line_that_joins_them() {
        let rows: [&[&str]; 3] = [
            &[],
            &["the key a"],
            &["the key a", "the key bb", "the key ccc"],
        ];
        for lines in rows {
            let mut counted = Joined::default();
            for line in lines {
                counted.add(line.len());
            }
            let written = joined_line(lines.iter().copied().map(Line::fixed).collect());
            assert_eq!(
                counted.bytes(),
                bytes_of(written.iter().map(Line::as_str)),
                "{lines:?}"
            );
        }
    }

    /// The short form keeps the line of headlines and the line of room lines only when both fit beside the lines that it
    /// always keeps, so each counts in what may be dropped. A line of 10 bytes joined alone is 12 bytes: the full stop
    /// and the LF.
    #[test]
    fn the_headlines_and_the_room_lines_each_count_in_what_the_short_form_may_drop() {
        let mut freed = Joined::default();
        freed.add(10);
        let rows = [
            ("both fit at the floor", FLOOR - 17, 5, true),
            ("1 byte of headlines over", FLOOR - 17, 6, false),
            (
                "1 byte over in what the short form always keeps",
                FLOOR - 16,
                5,
                false,
            ),
        ];
        for (name, required, headlines, want) in rows {
            assert_eq!(fits(required, headlines, &freed), want, "{name}");
        }
    }

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICI+OYalsDd3TYHdxzNL/0fFGVr43RSulSl7xv1WDC+L";

    /// A record of `role` and `scope` with 1 entry, which a row stands up as a target or as the record of a retire.
    fn held(role: HeldRole, scope: RevocationScope, id: &str) -> Held {
        let key = KeyLine::parse(KEY).expect("a key");
        Held {
            id: id.to_owned(),
            record: Record {
                role,
                tenant: "t".to_owned(),
                scope,
                ts: 0,
                add: vec![Entry {
                    shape: Shape::Key(key),
                }],
                retire: Vec::new(),
            },
            signers: Vec::new(),
        }
    }

    /// The plan's record of `held`, which judges `judged`, with no verdicts.
    fn dropped<'a>(held: &'a Held, judged: &[&'a str]) -> DroppedRecord<'a> {
        DroppedRecord {
            held,
            case: CarryCase::NoSigner,
            judged: judged.to_vec(),
            unjudged: Vec::new(),
            skipped: Vec::new(),
            entries: Vec::new(),
            retires: Vec::new(),
        }
    }

    fn verdict<'a>(acted: &[&'a str]) -> Verdict<'a> {
        Verdict {
            acted_on: acted.into(),
            carry_on: acted.into(),
            reason: None,
        }
    }

    /// 1 retire of a target as a row states it: the record that holds it, where it acted under head and where it
    /// lapses, whether it also stops on every server enrolled later, and whether a tenant pair keeps it.
    struct Spec {
        record: usize,
        acted: &'static [&'static str],
        lapses: &'static [&'static str],
        later: bool,
        kept: bool,
    }

    /// A retire in record `record` that acted on `servers` and stops on all of them, and on every server enrolled later
    /// when `later`.
    const fn stops(record: usize, servers: &'static [&'static str], later: bool) -> Spec {
        Spec {
            record,
            acted: servers,
            lapses: servers,
            later,
            kept: false,
        }
    }

    /// A retire in record `record` that a tenant pair keeps, so that it acts under next on `servers` and on every server
    /// enrolled later.
    const fn stays(record: usize, servers: &'static [&'static str]) -> Spec {
        Spec {
            record,
            acted: servers,
            lapses: &[],
            later: false,
            kept: true,
        }
    }

    /// The servers of the lines of a target follow what each of its retires says: where a stopping retire stops, every
    /// later server for a target of tenant scope only, less where another retire acts under next, and told against the
    /// servers that all the stopping retires judged. Records 1 and 2 judge 1 server each, and record 0 judges both.
    #[test]
    fn the_servers_of_a_targets_lines_follow_all_its_retires() {
        let rows = [
            (
                "a retire that stops everywhere",
                RevocationScope::Tenant,
                vec![stops(0, &["a", "b"], true)],
                Some("every server of the tenant"),
            ),
            (
                "a retire that acts under next on every later server leaves none",
                RevocationScope::Tenant,
                vec![stops(0, &["a", "b"], true), stays(0, &["a", "b"])],
                None,
            ),
            (
                "a target of 1 server's scope is not given back on later servers",
                RevocationScope::Server("a".to_owned()),
                vec![stops(0, &["a"], true)],
                Some("a"),
            ),
            (
                "the servers that each stopping retire judged all count",
                RevocationScope::Tenant,
                vec![stops(1, &["a"], true), stops(2, &["b"], true)],
                Some("every server of the tenant"),
            ),
        ];
        let holders: Vec<Held> = ["r0", "r1", "r2"]
            .into_iter()
            .map(|id| held(HeldRole::Owner, RevocationScope::Tenant, id))
            .collect();
        let judged: [&[&str]; 3] = [&["a", "b"], &["a"], &["b"]];
        let records: Vec<DroppedRecord> = holders
            .iter()
            .zip(judged)
            .map(|(held, judged)| dropped(held, judged))
            .collect();
        for (name, scope, specs, want) in rows {
            let target = held(HeldRole::Owner, scope, "target");
            let verdicts: Vec<Verdict> = specs.iter().map(|spec| verdict(spec.acted)).collect();
            let mut reading = Reading::new(&target);
            for (at, (spec, verdict)) in specs.iter().zip(&verdicts).enumerate() {
                let record = &records[spec.record];
                let item = Item {
                    record,
                    at: 0,
                    verdict,
                    kept: Vec::new(),
                    tenant_kept: spec.kept,
                    lapses: spec.lapses.to_vec(),
                    later: spec.later,
                    expired: false,
                };
                reading.take(record, at, &item);
            }
            let namer = Namer::new(None, [&target.record]);
            let ending = reading.finish(0, &namer, 0).expect("server names");
            let on = ending.and_then(|ending| {
                let line = ending.lines.first()?.as_str();
                line.split_once(" again on ").map(|(_, on)| on.to_owned())
            });
            assert_eq!(on.as_deref(), want, "{name}");
        }
    }

    fn ending<'a>(target: &'a Held, place: usize, on: &'static str) -> Ending<'a> {
        Ending {
            target,
            first: ("r", place),
            lines: vec![Line::join([
                Line::fixed("the key loses its logins again on "),
                Line::fixed(on),
            ])],
        }
    }

    /// The lines of the room records come in the order of their first retires and not in the order that the endings are
    /// held in, because every device writes the same text from the same records.
    #[test]
    fn room_lines_come_in_the_order_of_the_first_retires_whatever_order_they_are_held_in() {
        let first = held(HeldRole::Agent, RevocationScope::Tenant, "first");
        let second = held(HeldRole::Agent, RevocationScope::Tenant, "second");
        let ends = vec![
            ("second", ending(&second, 5, "b")),
            ("first", ending(&first, 1, "a")),
        ];
        let endings = Endings::new(ends, |ending| ending.first.1);
        let lines: Vec<&Line> = endings.room_lines().collect();
        let servers: Vec<&str> = lines
            .iter()
            .filter_map(|line| line.as_str().rsplit(' ').next())
            .collect();
        assert_eq!(servers, ["a", "b"]);
    }

    /// The retires of 1 target are held as the plan's own records and their places, so what the endings keep grows with
    /// the retires and never with the servers that they name. The destructuring of [`Source`] has no `..`, so a list of
    /// servers added to it fails to compile here, where its cost has to be answered for.
    #[test]
    fn the_retires_of_a_target_are_grouped_as_places_in_the_plans_own_records() {
        let target = held(HeldRole::Owner, RevocationScope::Tenant, "target");
        let mut holders = [
            held(HeldRole::Owner, RevocationScope::Tenant, "r0"),
            held(HeldRole::Owner, RevocationScope::Tenant, "r1"),
        ];
        holders[0].record.retire = vec!["other".to_owned(), "target".to_owned()];
        holders[1].record.retire = vec!["target".to_owned()];
        let mut records: Vec<DroppedRecord> =
            holders.iter().map(|held| dropped(held, &["a"])).collect();
        for record in &mut records {
            let retires = record.held.record.retire.len();
            record.retires = (0..retires)
                .map(|_| RetireVerdict {
                    verdict: verdict(&["a"]),
                    served: true,
                })
                .collect();
        }
        let by_id = HashMap::from([("target", &target)]);
        let plan: Vec<&DroppedRecord> = records.iter().collect();
        let groups = group_by_target(&plan, &by_id);
        let (_, sources) = &groups["target"];
        let wanted = [(&records[0], 1), (&records[1], 0)];
        assert_eq!(sources.len(), wanted.len());
        for (source, (want, want_at)) in sources.iter().zip(wanted) {
            let Source { record, at } = source;
            assert!(std::ptr::eq(*record, want), "the plan's own record");
            assert_eq!(*at, want_at);
        }
    }
}
