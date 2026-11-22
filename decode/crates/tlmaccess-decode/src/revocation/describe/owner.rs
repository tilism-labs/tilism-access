//! The description of an owner record, which the admin key signs after the owner approves it. The owner reads the change
//! sentence and not the details, which the prompt collapses, so the sentence leads with what gives access back, then
//! counts what the record revokes by kind and names the strongest entries first, and says how many admin keys it needs.
//! The details hold every entry.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashSet};

use super::entry::{self, Kind, counted};
use super::{record_details, refuse};
use crate::KeyLine;
use crate::description::{Description, Detail};
use crate::document::Fault;
use crate::policy::describe::need::Need;
use crate::refusal::Refusal;
use crate::revocation::authority::{Authority, Judged};
use crate::revocation::document::{Entry, Record, Role, Shape};
use crate::show::{joined, number, sentence_list};
use crate::text::{Text, escape};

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

/// Describes an owner record, and refuses one for another tenant than the stored policy's and one that holds an entry
/// that a host on the stored policy does not act on (see `Authority::judge_owner`).
///
/// With no stored policy nothing is judged and the description says so, since the owner reads the record and approves
/// it: its tenant is shown and not checked.
pub(super) fn describe(
    record: &Record,
    authority: Option<&Authority<'_>>,
) -> Result<Description, Refusal> {
    let rows = judge(record, authority).map_err(refuse(Role::Owner))?;
    let need = authority.map(|authority| authority.need(rows.iter().any(Row::touches_admin)));
    let mut details = record_details(record);
    details.extend(need.map(|need| Detail::labelled("signatures needed", need.text())));
    details.extend(rows.iter().enumerate().map(|(position, row)| {
        let text = entry::text(row.entry, row.judged.as_ref());
        Detail::new(position_label("add ", position), text)
    }));
    details.extend(record.clear.iter().enumerate().map(|(position, clear)| {
        let text = Text::join([
            Text::fixed("ends entry "),
            number(clear.index),
            Text::fixed(" of the record "),
            escape(&clear.record),
        ]);
        Detail::new(position_label("clear ", position), text)
    }));
    details.extend(record.retire.iter().enumerate().map(|(position, id)| {
        let text = Text::join([
            Text::fixed("drops the record "),
            escape(id),
            Text::fixed(" and all its entries"),
        ]);
        Detail::new(position_label("retire ", position), text)
    }));
    Description::new(
        reason(record),
        Text::fixed("Revocation"),
        headline(record, authority.is_some()),
        Some(change(record, &rows, need, authority)),
        details,
    )
}

/// Holds the record to the stored policy's tenant and judges each of its entries, or reads them as they are when there is
/// no stored policy.
fn judge<'a>(record: &'a Record, authority: Option<&Authority<'a>>) -> Result<Vec<Row<'a>>, Fault> {
    if let Some(authority) = authority {
        authority.check_tenant(record)?;
    }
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

/// The label of the row that holds the entry at `position` of the list that `list` names.
fn position_label(list: &'static str, position: usize) -> Text {
    Text::join([Text::fixed(list), number(position)])
}

fn reason(record: &Record) -> Text {
    let lists = [
        (record.add.len(), " entry", " entries"),
        (record.clear.len(), " clear", " clears"),
        (record.retire.len(), " retire", " retires"),
    ];
    let present = lists
        .into_iter()
        .filter(|(count, ..)| *count > 0)
        .map(|(count, one, many)| counted(count, one, many))
        .collect();
    Text::join([
        Text::fixed("publish a revocation record of "),
        sentence_list(present),
    ])
}

fn headline(record: &Record, stored: bool) -> Text {
    let mut parts = vec![
        Text::fixed("This signs a revocation record for the tenant "),
        escape(&record.tenant),
        Text::fixed(", which applies on "),
        super::scope_text(&record.scope),
        Text::fixed("."),
    ];
    if !stored {
        parts.push(Text::fixed(
            " No policy is stored on this Mac, so the tenant is not checked against one.",
        ));
    }
    Text::join(parts)
}

/// The change sentence: what gives access back, what the record revokes, and what it needs.
fn change(
    record: &Record,
    rows: &[Row<'_>],
    need: Option<Need>,
    authority: Option<&Authority<'_>>,
) -> Text {
    let sentences = [
        gives_back(record),
        revokes(rows),
        Some(needs(record, rows, need, authority)),
    ];
    joined(" ", sentences.into_iter().flatten())
}

/// What the clears and the retires end, which gives back what the earlier records took away.
fn gives_back(record: &Record) -> Option<Text> {
    let mut ended = Vec::new();
    if !record.clear.is_empty() {
        ended.push(Text::join([
            Text::fixed("clears "),
            counted(record.clear.len(), " entry", " entries"),
            Text::fixed(" of earlier records"),
        ]));
    }
    if !record.retire.is_empty() {
        ended.push(Text::join([
            Text::fixed("retires "),
            counted(record.retire.len(), " record", " records"),
        ]));
    }
    (!ended.is_empty()).then(|| {
        Text::join([
            Text::fixed("It ends earlier revocations, which gives that access back: it "),
            sentence_list(ended),
            Text::fixed("."),
        ])
    })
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
/// keys of CAs first, and then keys, principals, lines, IDs and serials.
fn revokes(rows: &[Row<'_>]) -> Option<Text> {
    if rows.is_empty() {
        return None;
    }
    let mut kinds: BTreeMap<Kind, usize> = BTreeMap::new();
    for row in rows {
        *kinds.entry(Kind::of(&row.entry.shape)).or_default() += 1;
    }
    let named = named_rows(rows);
    let mut listed: Vec<Text> = named
        .iter()
        .map(|row| entry::text(row.entry, row.judged.as_ref()))
        .collect();
    let more = rows.len().saturating_sub(named.len());
    if more > 0 {
        listed.push(Text::join([
            Text::fixed("and "),
            number(more),
            Text::fixed(" more, which the details list"),
        ]));
    }
    Some(Text::join([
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

/// How many admin keys the record needs, or that nothing can be said without a stored policy.
///
/// A clear or a retire needs as many signatures as the entry or record that it names, which this cannot see, so it is
/// said to need up to the threshold. The stored policy says nothing of the admin principals of a server's accounts, so a
/// principal entry may need the threshold at a host that treats the principal as an admin principal.
fn needs(
    record: &Record,
    rows: &[Row<'_>],
    need: Option<Need>,
    authority: Option<&Authority<'_>>,
) -> Text {
    let (Some(need), Some(authority)) = (need, authority) else {
        return Text::fixed(
            "No policy is stored on this Mac, so this cannot say how many admin keys the record needs, or whether it names an admin key or a break-glass key.",
        );
    };
    let mut parts = vec![
        Text::fixed("It needs "),
        need.text(),
        Text::fixed(" of the stored policy to sign it."),
    ];
    if !record.clear.is_empty() || !record.retire.is_empty() {
        parts.extend([
            Text::fixed(
                " A clear or a retire needs as many as the entry or record that it names, up to ",
            ),
            number(authority.threshold()),
            Text::fixed("."),
        ]);
    }
    let names_principal = rows.iter().any(|row| row.entry.shape.principal().is_some());
    if names_principal && need.signatures < authority.threshold() {
        parts.push(Text::fixed(
            " A host may need more for a principal that it treats as an admin principal, which the stored policy does not say.",
        ));
    }
    Text::join(parts)
}
