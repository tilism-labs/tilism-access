//! The description of an owner record, which the admin key signs after the owner approves it. The owner reads the change
//! sentence and not the details, which the prompt collapses, so the sentence counts what the record revokes by kind and
//! names the strongest entries first, and says how many admin keys it needs. The details hold every entry.
//!
//! A record with an `add` beside a `retire` is refused before it gets here (`Record::unsigned`), because no owner device
//! signs one (revocation.md, "Describing a record"). A record with a
//! `retire` gives back what an earlier record took away, and "Describing a record" has the describer name each entry
//! that it ends from the named record, which the caller must send. `sign --message-stdin` carries no named record, so
//! it holds none and refuses a retire.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashSet};

use super::ends::Ends;
use super::entry::{self, Kind};
use super::{record_details, refuse};
use crate::KeyLine;
use crate::carry::Held;
use crate::description::{Description, Detail};
use crate::document::Fault;
use crate::headline::Line;
use crate::policy::Doc;
use crate::policy::describe::need::Need;
use crate::refusal::Refusal;
use crate::revocation::authority::{Authority, Judged};
use crate::revocation::document::{Entry, Record, Role, Shape};
use crate::show::{TenantHold, counted, joined, number, sentence_list};
use crate::text::Text;

/// How many entries the change sentence names, strongest first, besides the keys of CAs, which it always names. The
/// details list every one.
const NAMED: usize = 5;

/// An entry of the record with what the stored policy says of it, when a policy is stored.
struct Row<'a> {
    entry: &'a Entry,
    judged: Option<Judged<'a>>,
}

impl Row<'_> {
    fn touches_admin(&self) -> bool {
        self.judged.is_some_and(|judged| judged.admin)
    }

    /// The key that the entry revokes when the stored policy holds it as the routine CA or a delegation's key. 1
    /// signature revokes it, yet it takes down every principal and line that the CA signs on every host, so the sentence
    /// never leaves it to the details.
    fn ca_key(&self) -> Option<&KeyLine> {
        match &self.entry.shape {
            Shape::Key(key) if self.judged.is_some_and(|judged| judged.class.is_some()) => {
                Some(key)
            }
            _ => None,
        }
    }

    /// Whether the sentence ranks the entry ahead of the rest.
    fn is_strong(&self) -> bool {
        self.touches_admin() || self.ca_key().is_some()
    }
}

/// Describes an owner record that [`read_owner`](super::read_owner) accepted. It refuses a record for another tenant
/// than the stored policy's, and one that holds an entry that a host on the stored policy does not act on (see
/// `Authority::judge_owner`).
///
/// `targets` are the records that the record's `retire` names, held by the caller to its IDs: 1 for each distinct ID,
/// in the order of the retire's first naming. They are `None` for a caller that holds none, which refuses a record
/// with a `retire`, because it cannot show what the retire gives back. A record that holds a retire is also refused
/// with no target, so that no description leaves a retire unsaid.
///
/// With no stored policy nothing is judged and the description says so, since the owner reads the record and approves
/// it: its tenant is not checked, so it opens the change (signer.md, item 5 of the open values).
pub(super) fn describe(
    record: &Record,
    authority: Option<&Authority<'_>>,
    targets: Option<&[Held]>,
) -> Result<Description, Refusal> {
    if !record.retire.is_empty() && targets.is_none_or(<[Held]>::is_empty) {
        return Err(Refusal::RevocationEndsUnseen);
    }
    let tenant = hold(record, authority).map_err(refuse(Role::Owner))?;
    let rows = judge(record, authority).map_err(refuse(Role::Owner))?;
    let head = authority.map(Authority::doc);
    let ends = targets
        .filter(|targets| !targets.is_empty())
        .map(|targets| Ends::of(&record.scope, targets, head))
        .transpose()?;
    let need = authority.map(|authority| authority.need(rows.iter().any(Row::touches_admin)));
    let floor = is_floor(authority, ends.is_some());
    let mut details = record_details(record);
    details.extend(need.map(|need| Detail::labelled("signatures needed", signatures(need, floor))));
    for (position, row) in rows.iter().enumerate() {
        let text = entry::text(row.entry, row.judged.as_ref(), head)?;
        details.push(Detail::new(
            Text::join([Text::fixed("add "), number(position)]),
            text,
        ));
    }
    details.extend(ends.iter().flat_map(Ends::details));
    let change = change(&rows, need, authority, floor, ends.as_ref())?;
    Description::new(
        reason(record, ends.as_ref()),
        Text::fixed("Revocation"),
        headlines(record, authority.is_some(), ends.as_ref())?,
        Some(joined(
            " ",
            tenant.open(&record.tenant).into_iter().chain([change]),
        )),
        details,
    )
}

/// The reason: what the record adds, and the records that its retire ends.
fn reason(record: &Record, ends: Option<&Ends<'_>>) -> Text {
    let adds = (!record.add.is_empty()).then(|| {
        Text::join([
            Text::fixed(" of "),
            counted(record.add.len(), "entry", "entries"),
        ])
    });
    let retires = ends.map(|ends| {
        let only_on = ends
            .only_on()
            .map(|on| Text::join([Text::fixed(" on "), on]));
        Text::join(
            [
                Text::fixed(" that ends "),
                counted(ends.len(), "record", "records"),
            ]
            .into_iter()
            .chain(only_on),
        )
    });
    Text::join(
        [Text::fixed("send a revocation record")]
            .into_iter()
            .chain(adds)
            .chain(retires),
    )
}

/// The headlines, in order: those of what the retires end, and the record's own.
fn headlines(record: &Record, stored: bool, ends: Option<&Ends<'_>>) -> Result<Vec<Line>, Refusal> {
    let mut lines = ends.map(Ends::headlines).transpose()?.unwrap_or_default();
    lines.push(headline(record, stored)?);
    Ok(lines)
}

/// Holds the record to the stored policy's tenant, or leaves it unheld when there is no stored policy.
fn hold(record: &Record, authority: Option<&Authority<'_>>) -> Result<TenantHold, Fault> {
    authority.map_or(Ok(TenantHold::Unheld), |authority| {
        authority.check_tenant(record).map(|()| TenantHold::Held)
    })
}

/// Judges each entry of the record, or reads them as they are when there is no stored policy.
fn judge<'a>(record: &'a Record, authority: Option<&Authority<'a>>) -> Result<Vec<Row<'a>>, Fault> {
    record
        .add
        .iter()
        .map(|entry| -> Result<Row<'a>, Fault> {
            let judged = authority
                .map(|authority| authority.judge_owner(entry))
                .transpose()?;
            Ok(Row { entry, judged })
        })
        .collect()
}

/// The record's own headline. Its tenant is text of the record, so the details hold it, and with no stored policy the
/// headline says that nothing checked it.
fn headline(record: &Record, stored: bool) -> Result<Line, Refusal> {
    let mut parts = vec![
        Line::fixed("This signs a revocation record, which applies on "),
        super::scope_line(&record.scope)?,
        Line::fixed("."),
    ];
    if !stored {
        parts.push(Line::fixed(
            " No policy is stored on this Mac, so the record's tenant is not checked against one.",
        ));
    }
    Ok(Line::join(parts))
}

/// The change sentence: what the record revokes when it adds an entry, what each retire ends, and what it needs.
fn change(
    rows: &[Row<'_>],
    need: Option<Need>,
    authority: Option<&Authority<'_>>,
    floor: bool,
    ends: Option<&Ends<'_>>,
) -> Result<Text, Refusal> {
    let revoked = (!rows.is_empty())
        .then(|| revokes(rows, authority.map(Authority::doc)))
        .transpose()?;
    let retires = ends.map(Ends::sentences).transpose()?.unwrap_or_default();
    let needed = needs(rows, need, authority, floor);
    Ok(joined(
        " ",
        revoked.into_iter().chain(retires).chain([needed]),
    ))
}

/// The rows that the change sentence names, strongest first: every CA key, and the `NAMED` strongest of the other rows,
/// so that the keys of CAs never push out an entry that touches admin access. A repeat of a CA key that the sentence
/// names already is left to the details, so that a record cannot swell the sentence by repeating one. A repeat is
/// judged by the key's identity, as a host removes a key, so the FIDO twins of 1 key, which differ in their application
/// string and which a record can make by the hundred, are 1 key.
fn named_rows<'r, 'a>(rows: &'r [Row<'a>]) -> Vec<&'r Row<'a>> {
    let mut strongest: Vec<&Row<'_>> = rows.iter().collect();
    strongest.sort_by_key(|row| (Reverse(row.is_strong()), Kind::of(&row.entry.shape)));
    let mut named = Vec::new();
    let mut ca_keys = HashSet::new();
    let mut others = 0;
    for row in strongest {
        let fresh = if let Some(key) = row.ca_key() {
            ca_keys.insert(key.identity())
        } else {
            others += 1;
            others <= NAMED
        };
        if fresh {
            named.push(row);
        }
    }
    named
}

/// What the entries revoke, counted by kind, and the strongest of them by name: those that touch admin access and the
/// keys of CAs first, and then keys, principals, lines, IDs and serials. `rows` must not be empty, so a caller says
/// nothing of a record that adds no entry, which only a record of a retire is.
fn revokes(rows: &[Row<'_>], head: Option<&Doc>) -> Result<Text, Refusal> {
    let mut kinds: BTreeMap<Kind, usize> = BTreeMap::new();
    for row in rows {
        *kinds.entry(Kind::of(&row.entry.shape)).or_default() += 1;
    }
    let named = named_rows(rows);
    let mut listed: Vec<Text> = named
        .iter()
        .map(|row| entry::text(row.entry, row.judged.as_ref(), head))
        .collect::<Result<_, _>>()?;
    let more = rows.len().saturating_sub(named.len());
    if more > 0 {
        listed.push(Text::join([
            Text::fixed("and "),
            number(more),
            Text::fixed(" more, which the details list"),
        ]));
    }
    Ok(Text::join([
        Text::fixed("It revokes "),
        sentence_list(
            kinds
                .into_iter()
                .map(|(kind, count)| kind.counted(count))
                .collect(),
        ),
        Text::fixed(", the strongest first: "),
        joined("; ", listed),
        Text::fixed("."),
    ]))
}

/// Whether the record's need is a floor and not the whole of what its retires need. A retire acts at the price of its
/// target, which is the most that any entry of the target needs and at least 1 (revocation.md, "Retires"), and which
/// is the threshold for a target that touches admin access. This describer judges no entry of a target, so where the
/// threshold is above 1 the record's need is the need of a record with no entries, which `Record::unsigned` makes of
/// any record that retires, so the description says what a retire costs.
fn is_floor(authority: Option<&Authority<'_>>, retires: bool) -> bool {
    retires && authority.is_some_and(|authority| authority.threshold() > 1)
}

/// The signatures that the record needs, as `at least` that many when [`is_floor`].
fn signatures(need: Need, floor: bool) -> Text {
    if floor {
        Text::join([Text::fixed("at least "), need.text()])
    } else {
        need.text()
    }
}

/// How many admin keys the record needs, or that nothing can be said without a stored policy.
///
/// The stored policy says nothing of the admin principals of a server's accounts, so a
/// principal entry may need the threshold at a host that treats the principal as an admin principal. A record that
/// `retires` needs at least its own need when `floor` (see [`is_floor`]), and says that a retire of a record that touches
/// admin access acts only once the threshold signs.
fn needs(
    rows: &[Row<'_>],
    need: Option<Need>,
    authority: Option<&Authority<'_>>,
    floor: bool,
) -> Text {
    let (Some(need), Some(authority)) = (need, authority) else {
        return Text::fixed(
            "No policy is stored on this Mac, so this cannot say how many admin keys the record needs, or whether it names an admin key or a break-glass key.",
        );
    };
    let mut parts = vec![
        Text::fixed("It needs "),
        signatures(need, floor),
        Text::fixed(" of the stored policy to sign it."),
    ];
    let names_principal = rows.iter().any(|row| row.entry.shape.principal().is_some());
    if names_principal && need.signatures < authority.threshold() {
        parts.push(Text::fixed(
            " A host may need more for a principal that it treats as an admin principal, which the stored policy does not say.",
        ));
    }
    if floor {
        parts.extend([
            Text::fixed(" A retire acts at the price of its target, so a retire of a record"),
            Text::fixed(" that touches admin access acts only once "),
            authority.need(true).text(),
            Text::fixed(" of the stored policy sign this record."),
        ]);
    }
    Text::join(parts)
}
