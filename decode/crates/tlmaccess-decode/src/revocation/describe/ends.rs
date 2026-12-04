//! The words for the servers that a line names and for what a retire ends, which the carry's description of a
//! `sign-publish` (`sign_publish::carried`) and the description of a `sign-record` (`owner`) use.
//!
//! The owner approves a record by these words, so each is written once. A line names its servers by [`Reach`], which
//! takes the first of the 4 forms of revocation.md ("What the owner's tool does", the describer paragraph) that fits,
//! so that the text of 1 line stays within a constant of its entry's size at any number of servers. A headline names
//! an entry as [`Namer`] writes it, and [`Headlines`] counts the headlines, and the entries and servers that they name,
//! for the count headline that leads them past 16. A retire is named by [`retire_sentence`], which gives the role and
//! scope of its target beside the entries (revocation.md, "Describing a record"). [`Ends`] is what a record to sign
//! says of all its retires, with no judged server, so its lines take forms 1, 2 and 4.

use std::collections::hash_map::Entry as Slot;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::convert::Infallible;

use super::{named_entry, scope_text};
use crate::KeyLine;
use crate::carry::{Held, Target};
use crate::description::Detail;
use crate::headline::{KeyName, Line, Name};
use crate::names::RevocationScope;
use crate::policy::Doc;
use crate::policy::targets::Target as On;
use crate::refusal::Refusal;
use crate::revocation::{HeldRole, Record, Shape};
use crate::show::{counted, joined, number};
use crate::text::{Text, escape};

/// The headlines past which a count headline leads them (revocation.md, the describer paragraph).
const GROUPED: usize = 16;

/// The most servers that a line names one by one, and the most that it leaves out of "every server ... but"
/// (revocation.md, "What the owner's tool does", the describer paragraph).
const NAMED: usize = 8;

/// The servers of a record's scope that a line tells its servers against: those that the carry judged, and those that
/// it did not.
pub(crate) struct Scope<'s, 'a> {
    pub(crate) judged: &'s [&'a str],
    pub(crate) unjudged: &'s [&'a str],
}

/// The servers that 1 line names, which `items` words by the first of the 4 forms of revocation.md that fits, so that
/// the text of a line stays within a constant of its entry's size at any number of servers. Every line that names
/// a list of servers goes through it, and each kind of line has its constructor, since only some may take form 3. The
/// reason that an item is not carried names 1 server, which is within a constant already.
pub(crate) struct Reach<'s, 'a> {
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
    /// The values of a grant's `on` or a scope's `hosts` through which a policy's subject reaches the servers, which
    /// form 4 names in parentheses (signer.md, "Approval headlines"). Every other line has none.
    through: &'s [&'a str],
}

impl<'s, 'a> Reach<'s, 'a> {
    /// The servers of a "regains" headline or a "loses ... again" line of 1 record, where its revocation stops.
    pub(crate) fn regains(named: &'s [&'a str], later: bool, scope: Scope<'s, 'a>) -> Self {
        Self {
            named,
            later,
            scope: Some(scope),
            complement: true,
            through: &[],
        }
    }

    /// The servers of any other line, which stop nowhere later and take all 4 forms.
    pub(crate) fn servers(named: &'s [&'a str], scope: Scope<'s, 'a>) -> Self {
        Self::regains(named, false, scope)
    }

    /// The servers of a "may regain" headline, which the carry did not judge and so lie outside every scope.
    pub(crate) fn may_regain(named: &'s [&'a str]) -> Self {
        Self {
            named,
            later: false,
            scope: None,
            complement: false,
            through: &[],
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

    /// The servers of a line of a record to sign, where its retire ends a target, which is where both records apply.
    /// `sign-record` judges no server, so the line's servers are the whole scope that it tells them against: a line of
    /// `servers` names them by form 2 up to 8 and by form 4 past it, and a line that is `tenant_wide` takes form 1.
    /// None takes form 3, which has no judged server to leave out. The count headline takes the same forms over the
    /// union of its headlines' servers, tenant-wide when any headline is.
    pub(crate) fn ended(servers: &'s [&'a str], tenant_wide: bool) -> Self {
        Self {
            named: servers,
            later: tenant_wide,
            scope: Some(Scope {
                judged: servers,
                unjudged: &[],
            }),
            complement: false,
            through: &[],
        }
    }

    /// The servers where a subject of a policy gains or loses, in a headline of a policy's change (signer.md, "Approval
    /// headlines"): `named`, in name order, are the line's servers, `servers`, every server of the policy, are the
    /// scope's servers and all judged, `later` is whether the subject reaches every server enrolled later by `*`, and
    /// `through` are the values of `on` or of a scope's `hosts` through which it reaches them. It takes forms 1, 2 and 4
    /// in that order, as a record of tenant scope does, and form 4 names `through` in parentheses, each once and byte by
    /// byte, so that neither a move from 1 tag to another nor a gain on other servers named one by one reads the same.
    pub(crate) fn policy(
        named: &'s [&'a str],
        later: bool,
        servers: &'s [&'a str],
        through: &'s [&'a str],
    ) -> Self {
        Self {
            through,
            ..Self::count(
                named,
                later,
                Scope {
                    judged: servers,
                    unjudged: &[],
                },
            )
        }
    }

    /// The servers as a headline names them.
    ///
    /// # Errors
    ///
    /// [`Refusal::Description`] for a server that is not a server name, which its reader refused already.
    pub(crate) fn line(&self) -> Result<Line, Refusal> {
        self.written()
    }

    /// The servers as a listing names them, in the same words as [`Self::line`].
    pub(crate) fn text(&self) -> Text {
        let Ok(text) = self.written::<Text>();
        text
    }

    fn written<W: Words>(&self) -> Result<W, W::Fault> {
        let mut parts = Vec::new();
        for item in self.items()? {
            if !parts.is_empty() {
                parts.push(W::fixed(", "));
            }
            parts.push(item);
        }
        Ok(W::join(parts))
    }

    /// The items of the list that names the servers, which are 1 phrase for the forms 1, 3 and 4.
    fn items<W: Words>(&self) -> Result<Vec<W>, W::Fault> {
        let (named, later) = (self.named, self.later);
        let enrolled_later = || W::fixed("every server enrolled later");
        let every = self.scope.as_ref().is_some_and(|scope| {
            later && scope.unjudged.is_empty() && named.len() == scope.judged.len()
        });
        if every {
            return Ok(vec![W::fixed("every server of the tenant")]);
        }
        if named.len() <= NAMED {
            let mut servers = named
                .iter()
                .map(|server| W::server(server))
                .collect::<Result<Vec<_>, _>>()?;
            servers.extend(later.then(enrolled_later));
            return Ok(servers);
        }
        if let Some(all_but) = self.all_but()? {
            return Ok(vec![all_but]);
        }
        let mut count = vec![W::number(named.len()), W::fixed(" servers")];
        count.extend(later.then(|| W::fixed(" and every server enrolled later")));
        let through: BTreeSet<&str> = self.through.iter().copied().collect();
        if !through.is_empty() {
            count.push(W::fixed(" ("));
            for (at, on) in through.into_iter().enumerate() {
                if at > 0 {
                    count.push(W::fixed(", "));
                }
                count.push(W::on(on)?);
            }
            count.push(W::fixed(")"));
        }
        Ok(vec![W::join(count)])
    }

    /// Form 3: every server of the tenant, or every judged server of the scope, but the servers that the line does not
    /// name, when those are at most [`NAMED`].
    fn all_but<W: Words>(&self) -> Result<Option<W>, W::Fault> {
        let Some(scope) = self.scope.as_ref().filter(|_| self.complement) else {
            return Ok(None);
        };
        let unjudged = if self.later { scope.unjudged } else { &[] };
        let Some(left) = (scope.judged.len() + unjudged.len()).checked_sub(self.named.len()) else {
            return Ok(None);
        };
        if left > NAMED {
            return Ok(None);
        }
        let all = W::fixed(if self.later {
            "every server of the tenant"
        } else {
            "every judged server of its scope"
        });
        let named: HashSet<&str> = self.named.iter().copied().collect();
        let mut out: Vec<&str> = (scope.judged.iter().chain(unjudged).copied())
            .filter(|server| !named.contains(server))
            .collect();
        // A line whose servers are not all in its scope leaves out another number than the count above, and has no
        // form 3.
        if out.len() != left {
            return Ok(None);
        }
        if left == 0 {
            return Ok(Some(all));
        }
        out.sort_unstable();
        let mut parts = vec![all, W::fixed(" but ")];
        for (at, server) in out.into_iter().enumerate() {
            if at > 0 {
                parts.push(W::fixed(", "));
            }
            parts.push(W::server(server)?);
        }
        Ok(Some(W::join(parts)))
    }
}

/// The 2 forms in which a line of servers is written from 1 choice of form: a headline's [`Line`], which holds a server
/// only as a name that passed its grammar, and a listing's [`Text`], which escapes it.
trait Words: Sized {
    type Fault;
    fn fixed(phrase: &'static str) -> Self;
    fn server(name: &str) -> Result<Self, Self::Fault>;
    /// A value of a grant's `on` or a scope's `hosts`, as the document spells it.
    fn on(value: &str) -> Result<Self, Self::Fault>;
    fn number(count: usize) -> Self;
    fn join(parts: Vec<Self>) -> Self;
}

impl Words for Line {
    type Fault = Refusal;

    fn fixed(phrase: &'static str) -> Self {
        Self::fixed(phrase)
    }

    fn server(name: &str) -> Result<Self, Refusal> {
        Name::server(name).map(|name| Self::name(&name))
    }

    /// `*`, `tag:` and a tag, or a host's key, each part held to its grammar, which a tag shares with a server name.
    fn on(value: &str) -> Result<Self, Refusal> {
        match On::of(value) {
            On::Any => Ok(Self::fixed("*")),
            On::Tag(tag) => Ok(Self::join([Self::fixed("tag:"), Self::server(tag)?])),
            On::Host(host) => Self::server(host),
        }
    }

    fn number(count: usize) -> Self {
        Self::number(count)
    }

    fn join(parts: Vec<Self>) -> Self {
        Self::join(parts)
    }
}

impl Words for Text {
    type Fault = Infallible;

    fn fixed(phrase: &'static str) -> Self {
        Self::fixed(phrase)
    }

    fn server(name: &str) -> Result<Self, Infallible> {
        Ok(escape(name))
    }

    fn on(value: &str) -> Result<Self, Infallible> {
        Ok(escape(value))
    }

    fn number(count: usize) -> Self {
        number(count)
    }

    fn join(parts: Vec<Self>) -> Self {
        Self::join(parts)
    }
}

/// The place of an entry in 1 approval: its record's place among the records in the order in which the caller supplies
/// them, which for a helper is the order of the request's chunks, and its own place among the record's entries, each
/// counted from 0 here and from 1 in the text (signer.md, "Approval headlines").
#[derive(Clone, Copy)]
pub(crate) struct Place {
    pub(crate) record: usize,
    pub(crate) entry: usize,
}

/// How the headlines of 1 approval name its revocation entries, in signer.md's fixed words ("Approval headlines"). An
/// ID entry's `id` and a line entry's `command` are text that whoever wrote the record chose, so a headline names the
/// entry by an agent of the verified head, by its principal or by its place, and the listings and the details hold the
/// `id` and the `command`. Every CA and key is named as [`KeyName`] names it by the head.
///
/// It is built once from every record that the approval names entries of, because whether a line entry is named by
/// its place depends on the others: 2 line entries of 1 principal under 1 CA with 2 commands would read alike, so each
/// is named by its place instead.
pub(crate) struct Namer<'a> {
    head: Option<&'a Doc>,
    /// The CA, by wire form, and the principal of each line entry whose `<who>` another line entry of the approval
    /// with another command shares. A CA's name is its wire form's, so 2 CAs read alike only when they are 1 key.
    shared: HashSet<(&'a [u8], &'a str)>,
}

impl<'a> Namer<'a> {
    /// The namer of an approval whose verified policy head is `head`, or that holds none, and whose records, in any
    /// order, are `records`.
    pub(crate) fn new(
        head: Option<&'a Doc>,
        records: impl IntoIterator<Item = &'a Record<HeldRole>>,
    ) -> Self {
        let mut commands: HashMap<(&[u8], &str), &str> = HashMap::new();
        let mut shared = HashSet::new();
        let lines = records.into_iter().flat_map(|record| &record.add);
        for entry in lines {
            let Shape::Line {
                ca,
                principal,
                command,
            } = &entry.shape
            else {
                continue;
            };
            let who = (ca.wire(), principal.as_str());
            match commands.entry(who) {
                Slot::Vacant(slot) => {
                    slot.insert(command);
                }
                Slot::Occupied(slot) if *slot.get() != command.as_str() => {
                    shared.insert(who);
                }
                Slot::Occupied(_) => {}
            }
        }
        Self { head, shared }
    }

    /// The `<who>` and `<what>` of the headline of the entry of `shape` at `place`.
    ///
    /// # Errors
    ///
    /// [`Refusal::Description`] for a principal outside its grammar, which the record's reader refused already, or a
    /// name of the head outside its grammar, which the head's reader refused already.
    pub(crate) fn who_and_what(
        &self,
        shape: &Shape,
        place: Place,
    ) -> Result<(Line, Line), Refusal> {
        let key = |key: &KeyLine| KeyName::of(key, self.head).map(|name| Line::key(&name));
        let under = |lead: Line, ca: &KeyLine| -> Result<Line, Refusal> {
            Ok(Line::join([lead, Line::fixed(" under "), key(ca)?]))
        };
        let principal = |principal: &str| Name::principal(principal).map(|name| Line::name(&name));
        Ok(match shape {
            Shape::Key(line) => (key(line)?, Line::fixed("every login it gives")),
            Shape::Serial { ca, serial, .. } => (
                under(
                    Line::join([Line::fixed("certificate "), Line::number(*serial)]),
                    ca,
                )?,
                Line::fixed("its logins"),
            ),
            Shape::Id { ca, id, .. } => {
                let lead = match self.agent(id) {
                    Some(agent) => Line::join([
                        Line::name(&Name::agent(agent)?),
                        Line::fixed("'s certificates"),
                    ]),
                    None => placed("ID entry ", place),
                };
                (under(lead, ca)?, Line::fixed("their logins"))
            }
            Shape::Principal { ca, principal: who } => (
                principal(who)?,
                Line::join([Line::fixed("every line of "), key(ca)?]),
            ),
            Shape::Line {
                ca, principal: who, ..
            } => {
                let lead = if self.shared.contains(&(ca.wire(), who.as_str())) {
                    placed("line entry ", place)
                } else {
                    Line::join([principal(who)?, Line::fixed("'s forced-command line")])
                };
                (under(lead, ca)?, Line::fixed("its logins"))
            }
        })
    }

    /// The name of the head's agent that `id` is, which the head holds as a name that passed its grammar.
    fn agent(&self, id: &str) -> Option<&'a str> {
        let head = self.head?;
        head.agents
            .members()
            .map(|(name, _)| name)
            .find(|name| *name == id)
    }
}

/// "<kind> <e> of record <r>", the name of an entry by its place.
fn placed(kind: &'static str, place: Place) -> Line {
    Line::join([
        Line::fixed(kind),
        Line::number(place.entry + 1),
        Line::fixed(" of record "),
        Line::number(place.record + 1),
    ])
}

/// What the count headline reads of the headlines, taken as each is written, so that it grows with the servers that
/// they name and the entries, and not with the number of headlines.
#[derive(Default)]
pub(crate) struct Headlines<'a> {
    /// The headlines, those of the form "may regain" included.
    count: usize,
    /// The entries that they name, each once by its fields however many headlines name it (revocation.md, the
    /// describer paragraph, <M>).
    entries: HashSet<Target<'a>>,
    /// The servers that they name, and whether any stops on every server enrolled later.
    servers: HashSet<&'a str>,
    later: bool,
}

impl<'a> Headlines<'a> {
    /// Takes in 1 headline, which names the entry of `shape` on `named` and, when `later`, on every server enrolled
    /// later.
    pub(crate) fn note(&mut self, shape: &'a Shape, named: &[&'a str], later: bool) {
        self.count += 1;
        self.entries.insert(Target::of(shape));
        self.servers.extend(named);
        self.later |= later;
    }

    /// The number of headlines taken in.
    pub(crate) const fn count(&self) -> usize {
        self.count
    }

    /// Whether a count headline leads the headlines (revocation.md, the describer paragraph).
    pub(crate) const fn is_grouped(&self) -> bool {
        self.count > GROUPED
    }

    /// The tail of a count headline, which each describer leads with its own words: what the headlines give back and
    /// where, with `scope` as the servers that they are told against.
    pub(crate) fn giving_back(&self, scope: Scope<'_, 'a>) -> Result<Line, Refusal> {
        let named = self.sorted_servers();
        self.tail(&Reach::count(&named, self.later, scope))
    }

    /// The tail of the count headline of a describer that judges no server, which tells the servers that the headlines
    /// name against themselves ([`Reach::ended`]).
    pub(crate) fn giving_back_ended(&self) -> Result<Line, Refusal> {
        let named = self.sorted_servers();
        self.tail(&Reach::ended(&named, self.later))
    }

    /// The servers that the headlines name, in name order.
    fn sorted_servers(&self) -> Vec<&'a str> {
        let mut named: Vec<&str> = self.servers.iter().copied().collect();
        named.sort_unstable();
        named
    }

    /// The tail in revocation.md's words, which say "revocation entries" at any count.
    fn tail(&self, servers: &Reach<'_, '_>) -> Result<Line, Refusal> {
        Ok(Line::join([
            Line::fixed(", giving back access that "),
            Line::number(self.entries.len()),
            Line::fixed(" revocation entries took away on "),
            servers.line()?,
            Line::fixed("."),
        ]))
    }
}

/// The words that open every sentence naming a retire, [`retire_sentence`]'s and the one a caller with no target writes.
pub(crate) const RETIRE_LEAD: &str = "A retire ends the record ";

/// The sentence that names a retire's target, 1 for each ID that the retire names: the record's role and scope and each
/// of its entries, with their keys named by `head`, the verified policy head when the describer holds one. It takes the
/// target as held, because a describer of a record to sign refuses a retire whose target it lacks (revocation.md,
/// "Describing a record"); a caller with no target decides for itself how to word that case.
///
/// # Errors
///
/// [`Refusal::Description`] when `head` holds a name of a key outside its grammar.
pub(crate) fn retire_sentence(
    id: &str,
    target: &Held,
    head: Option<&Doc>,
) -> Result<Text, Refusal> {
    let record = &target.record;
    Ok(Text::join([
        Text::fixed(RETIRE_LEAD),
        escape(id),
        Text::fixed(" of the role "),
        record.role.written(),
        Text::fixed(", which applies on "),
        scope_text(&record.scope),
        Text::fixed(" and holds "),
        holdings(record, head)?,
        Text::fixed("."),
    ]))
}

/// Where a retire of a record of 1 scope ends a target of another: a retire acts on a host whose set holds its own
/// record, so it ends a target where both records apply (revocation.md, "Retires").
enum Meet<'s> {
    /// Every server of the tenant: both records are of tenant scope.
    Tenant,
    /// The 1 server where both apply, because 1 of the records is of that server and the other is of the tenant or of
    /// the same server.
    Server(&'s str),
    /// No server: the records are of 2 different servers.
    Nowhere,
}

impl<'s> Meet<'s> {
    fn of(by: &'s RevocationScope, target: &'s RevocationScope) -> Self {
        match (by, target) {
            (RevocationScope::Tenant, RevocationScope::Tenant) => Self::Tenant,
            (RevocationScope::Server(server), RevocationScope::Tenant)
            | (RevocationScope::Tenant, RevocationScope::Server(server)) => Self::Server(server),
            (RevocationScope::Server(by), RevocationScope::Server(target)) if by == target => {
                Self::Server(by)
            }
            (RevocationScope::Server(_), RevocationScope::Server(_)) => Self::Nowhere,
        }
    }
}

/// What the retires of an owner record that `sign-record` describes end (revocation.md, "Describing a record"): the
/// headline of each entry of each target, the sentence that names each target, and the rows that hold it. It is built
/// once from the targets in the order of the retire's first naming, which the caller has held to the retire's IDs by
/// their hash, so that every line of the description comes from the same reading of the same targets.
///
/// No clock filters an entry: "Describing a record" names every entry of each target and gives the describer no clock,
/// and a helper whose clock is skewed must never drop a headline. The carry's filter is the carry's own.
pub(crate) struct Ends<'a> {
    /// The scope of the record that retires.
    by: &'a RevocationScope,
    targets: &'a [Held],
    /// The stored policy, which names the keys, or `None` when nothing is stored.
    head: Option<&'a Doc>,
    /// The headline of each entry that a retire ends, in the order of the targets and of their entries.
    lines: Vec<Line>,
    tally: Headlines<'a>,
}

impl<'a> Ends<'a> {
    /// Reads each target once, for the headlines of the entries that the retire of a record of scope `by` ends in it,
    /// with each entry named by `head`, the stored policy, and by its place. The targets are the records of the request
    /// after the record to sign, in the order of its chunks, and are counted from the first of them, because the record
    /// to sign holds no entry that a line could name (`Record::unsigned`).
    ///
    /// # Errors
    ///
    /// [`Refusal::Description`] for a server or a principal outside its grammar, which the reader refused already.
    pub(crate) fn of(
        by: &'a RevocationScope,
        targets: &'a [Held],
        head: Option<&'a Doc>,
    ) -> Result<Self, Refusal> {
        let namer = Namer::new(head, targets.iter().map(|target| &target.record));
        let mut tally = Headlines::default();
        let mut lines = Vec::new();
        for (record, target) in targets.iter().enumerate() {
            let (servers, tenant_wide) = match Meet::of(by, &target.record.scope) {
                Meet::Tenant => (Vec::new(), true),
                Meet::Server(server) => (vec![server], false),
                Meet::Nowhere => continue,
            };
            let on = Reach::ended(&servers, tenant_wide).line()?;
            for (entry, added) in target.record.add.iter().enumerate() {
                let place = Place { record, entry };
                let (who, what) = namer.who_and_what(&added.shape, place)?;
                tally.note(&added.shape, &servers, tenant_wide);
                lines.push(Line::join([
                    who,
                    Line::fixed(" regains "),
                    what,
                    Line::fixed(" on "),
                    on.clone(),
                ]));
            }
        }
        Ok(Self {
            by,
            targets,
            head,
            lines,
            tally,
        })
    }

    /// The lines that lead the description's headlines, in their order: the count headline when more than 16 headlines
    /// follow, and then 1 line that joins the headline of each entry with `; `.
    ///
    /// # Errors
    ///
    /// [`Refusal::Description`] for a server outside its grammar, which the reader refused already.
    pub(crate) fn headlines(&self) -> Result<Vec<Line>, Refusal> {
        let mut lines = Vec::new();
        if self.tally.is_grouped() {
            lines.push(Line::join([
                Line::number(self.tally.count()),
                Line::fixed(" revocations stop when this record takes effect"),
                self.tally.giving_back_ended()?,
            ]));
        }
        if !self.lines.is_empty() {
            let all = Line::joined("; ", self.lines.iter().cloned());
            lines.push(Line::join([all, Line::fixed(".")]));
        }
        Ok(lines)
    }

    /// The sentence of each target, in the order of the retire's first naming: [`retire_sentence`], and for a target
    /// that a record of 1 server ends on fewer servers than the target applies on, a sentence that names where. That is
    /// a target of another server, which it ends nowhere, and a target of the tenant, which it ends on 1 server alone.
    ///
    /// # Errors
    ///
    /// [`Refusal::Description`] when the head holds a name of a key outside its grammar.
    pub(crate) fn sentences(&self) -> Result<Vec<Text>, Refusal> {
        self.targets
            .iter()
            .map(|target| {
                let sentence = retire_sentence(&target.id, target, self.head)?;
                let reach = match (self.meets(target), &target.record.scope) {
                    (Meet::Nowhere, _) => Text::fixed("none of its entries"),
                    (Meet::Server(server), RevocationScope::Tenant) => Text::join([
                        Text::fixed("its entries only on "),
                        Reach::ended(&[server], false).text(),
                    ]),
                    _ => return Ok(sentence),
                };
                Ok(Text::join([
                    sentence,
                    Text::fixed(" This record applies only on "),
                    scope_text(self.by),
                    Text::fixed(", so the retire ends "),
                    reach,
                    Text::fixed("."),
                ]))
            })
            .collect()
    }

    /// The row of each target: its ID, role and scope, and how many entries it holds.
    pub(crate) fn details(&self) -> Vec<Detail> {
        let rows = self.targets.iter().enumerate();
        rows.map(|(at, target)| {
            let record = &target.record;
            Detail::new(
                Text::join([Text::fixed("retire "), number(at)]),
                Text::join([
                    escape(&target.id),
                    Text::fixed(", a record of the role "),
                    record.role.written(),
                    Text::fixed(" that applies on "),
                    scope_text(&record.scope),
                    Text::fixed(", with "),
                    counted(record.add.len(), "entry", "entries"),
                ]),
            )
        })
        .collect()
    }

    /// How many records the retires end, which leaves out a target that applies on no server where the record does.
    pub(crate) fn len(&self) -> usize {
        let ends = |target: &&Held| !matches!(self.meets(target), Meet::Nowhere);
        self.targets.iter().filter(ends).count()
    }

    /// Where the record's retire and `target` both apply.
    fn meets<'s>(&'s self, target: &'s Held) -> Meet<'s> {
        Meet::of(self.by, &target.record.scope)
    }

    /// Where the retires end their targets when the record is of 1 server, which is on that server alone whatever
    /// the target's scope, and `None` for a record of the tenant, which ends each target wherever the target applies.
    pub(crate) fn only_on(&self) -> Option<Text> {
        let RevocationScope::Server(server) = self.by else {
            return None;
        };
        Some(Reach::ended(&[server.as_str()], false).text())
    }
}

/// What a record holds: its entries, or for a record with none, its retires, because a record of only `retire` is
/// legal (revocation.md, "The revocation record object") and a sentence that named nothing would read as a record that
/// holds nothing. The reader refuses a record with neither, so one with no entry holds at least 1 retire.
fn holdings(record: &Record<HeldRole>, head: Option<&Doc>) -> Result<Text, Refusal> {
    if !record.add.is_empty() {
        let entries = record
            .add
            .iter()
            .map(|entry| named_entry(entry, head))
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(joined("; ", entries));
    }
    Ok(Text::join([
        Text::fixed("no entry, only "),
        counted(record.retire.len(), "retire", "retires"),
    ]))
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
        /// A line of a record to sign, which judges no server.
        Ended,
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

    const ROWS: [Row; 16] = [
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
        Row {
            name: "form 1 for a line of a record to sign that ends a tenant-wide target",
            named: 0,
            judged: 20,
            unjudged: 0,
            later: true,
            kind: Kind::Ended,
            want: "every server of the tenant",
        },
        Row {
            name: "form 2 for a line of a record to sign at 8 servers",
            named: 8,
            judged: 20,
            unjudged: 0,
            later: false,
            kind: Kind::Ended,
            want: "s01, s02, s03, s04, s05, s06, s07, s08",
        },
        Row {
            name: "form 4 for a line of a record to sign at 9 servers, which has no form 3",
            named: 9,
            judged: 9,
            unjudged: 0,
            later: false,
            kind: Kind::Ended,
            want: "9 servers",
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
                Kind::Ended => Reach::ended(named, row.later),
            };
            assert_eq!(
                reach.line().expect("server names").as_str(),
                row.want,
                "{}",
                row.name
            );
        }
    }

    /// A policy's line names in form 4 the values of `on` through which its subject reaches the servers, each once and
    /// in byte order, so a move from 1 tag to another over the same servers reads as the change it is. It takes no form
    /// 3, and forms 1 and 2 name no value.
    #[test]
    fn a_policy_line_in_form_4_names_the_targets_that_reach_its_servers() {
        let all = judged();
        let servers: Vec<&str> = all.iter().take(17).map(String::as_str).collect();
        let nine = &servers[..9];
        let line = |named: &[&str], later: bool, through: &[&str]| {
            Reach::policy(named, later, &servers, through)
                .line()
                .expect("server names")
                .as_str()
                .to_owned()
        };
        let rows = [
            (
                "form 4 through 1 tag",
                line(nine, false, &["tag:a"]),
                "9 servers (tag:a)",
            ),
            (
                "form 4 through another tag",
                line(nine, false, &["tag:b"]),
                "9 servers (tag:b)",
            ),
            (
                "form 4 through a host and a tag, each once",
                line(&servers[..10], false, &["tag:web", "db1", "tag:web"]),
                "10 servers (db1, tag:web)",
            ),
            (
                "form 4 and later through *",
                line(nine, true, &["*"]),
                "9 servers and every server enrolled later (*)",
            ),
            (
                "form 2 names no target",
                line(&servers[..2], false, &["tag:a"]),
                "s01, s02",
            ),
            (
                "form 1 names no target",
                line(&servers, true, &["*"]),
                "every server of the tenant",
            ),
        ];
        for (name, got, want) in rows {
            assert_eq!(got, want, "{name}");
        }
    }

    /// A line that names a server outside its scope has no form 3, even when it names as many servers as the scope
    /// holds, because form 3 would then say that it names every judged server. No line that may take form 3 names a
    /// server outside its scope today: the "may regain" headline does, but it has no scope and so no form 3. The
    /// owner room names only full servers, and every full server is judged, since a server pair is carried only on a
    /// judged server and a tenant pair needs a tenant record that covers its whole scope. The guard keeps form 3 from
    /// claiming "every judged server" for a caller that does.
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
        assert_eq!(reach.line().expect("server names").as_str(), "9 servers");
    }

    /// The count headline's <M> counts the entries that the headlines name, each once by its fields: 2 ID entries of 1
    /// agent under 1 CA read alike in a headline and are 2 entries, and the same entry headlined twice is 1.
    #[test]
    fn the_count_headline_counts_each_entry_once_by_its_fields() {
        const CA: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICI+OYalsDd3TYHdxzNL/0fFGVr43RSulSl7xv1WDC+L";
        let id = |not_after| Shape::Id {
            ca: KeyLine::parse(CA).expect("a key line"),
            id: "ci".to_owned(),
            not_after: Some(not_after),
        };
        let shapes = [id(1), id(2), id(1)];
        let mut tally = Headlines::default();
        for shape in &shapes {
            tally.note(shape, &[], true);
        }
        assert_eq!(
            tally.giving_back_ended().expect("no server").as_str(),
            ", giving back access that 2 revocation entries took away on every server of the tenant."
        );
    }

    /// A retire names the role of a held target as the target's `role` field writes it, with the delegation's ID for a
    /// delegated record, and the scope that it applies on, for a target of each of the 4 roles at each kind of scope.
    #[test]
    fn a_retire_names_its_target_by_the_role_field_and_the_scope() {
        const KEY: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICI+OYalsDd3TYHdxzNL/0fFGVr43RSulSl7xv1WDC+L";
        const TENANT: &str = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77";
        let roles = [
            ("tlmaccess-revoke-owner", "owner"),
            ("tlmaccess-revoke-narrowing", "narrowing"),
            ("tlmaccess-revoke-agent", "agent"),
            ("tlmaccess-revoke-delegated", "delegated:ops"),
        ];
        let scopes = [
            ("tenant", "every server of the tenant"),
            ("server:web1", "the server web1"),
        ];
        for (namespace, role) in roles {
            for (scope, words) in scopes {
                let message = format!(
                    r#"{{"add":[{{"key":"{KEY}"}}],"role":"{role}","scope":"{scope}","tenant":"{TENANT}","ts":1690000007}}"#
                );
                let held = Held::read(namespace, message.as_bytes(), Vec::new()).expect("a record");
                let entry = named_entry(&held.record.add[0], None).expect("a head-free name");
                let id = &held.id;
                let want = format!(
                    "A retire ends the record {id} of the role {role}, which applies on {words} and holds {}.",
                    entry.as_str()
                );
                let got = retire_sentence(id, &held, None).expect("a head-free sentence");
                assert_eq!(got.as_str(), want, "{role} at {scope}");
            }
        }
    }

    /// A target with no entry, which only `retire` makes, is named by what it holds instead of by nothing.
    #[test]
    fn a_retire_names_what_a_target_with_no_entry_holds() {
        const TENANT: &str = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77";
        let id = format!("sha256:{}", "ab".repeat(32));
        let other = format!("sha256:{}", "cd".repeat(32));
        let rows = [
            (
                "1 retire",
                format!(r#""retire":["{id}"],"#),
                "no entry, only 1 retire",
            ),
            (
                "2 retires",
                format!(r#""retire":["{id}","{other}"],"#),
                "no entry, only 2 retires",
            ),
        ];
        for (name, lists, holds) in rows {
            let message = format!(
                r#"{{{lists}"role":"owner","scope":"tenant","tenant":"{TENANT}","ts":1690000007}}"#
            );
            let held = Held::read("tlmaccess-revoke-owner", message.as_bytes(), Vec::new())
                .expect("a record");
            let want = format!(
                "A retire ends the record {} of the role owner, which applies on every server of the tenant and holds {holds}.",
                held.id
            );
            assert_eq!(
                retire_sentence(&held.id, &held, None)
                    .expect("a head-free sentence")
                    .as_str(),
                want,
                "{name}"
            );
        }
    }
}
