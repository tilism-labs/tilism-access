//! The words of the description: what the owner reads at the top of the prompt, in the change sentence and in the details.

use super::Described;
use super::need::Need;
use super::report::{Action, Kind, Report};
use super::services::{console_moves, warned};
use crate::change::operator_name;
use crate::description::{Description, Detail};
use crate::head::Step;
use crate::headline::{Line, Ordered, order};
use crate::policy::Doc;
use crate::refusal::Refusal;
use crate::show::{TenantHold, account_name, joined, number, sentence_list};
use crate::text::{Text, escape};
use crate::utc::signed_moment;

/// The version of a tenant's first document, which is the only 1 that its own keys check.
pub(crate) const FIRST_VERSION: u64 = 1;

/// The stored policy that a document is described against.
pub(super) struct Against {
    pub(super) version: u64,
    pub(super) standing: Step,
    /// What the change needs of the stored policy's admin keys.
    pub(super) need: Need,
}

/// What the description says, gathered by the describer.
pub(super) struct Facts<'a> {
    pub(super) doc: &'a Doc,
    /// The hash of the bytes that the key signs, as a document spells a hash.
    pub(super) hash: String,
    /// The stored policy, or `None` when none is stored.
    pub(super) stored: Option<&'a Doc>,
    /// Whether `follow` held the document's tenant to the stored or the enrolled one, or [`TenantHold::Baseline`] for
    /// an approval that opens it whatever held it.
    pub(super) tenant: TenantHold,
    /// `None` when no policy is stored.
    pub(super) against: Option<Against>,
    pub(super) report: &'a Report,
}

/// The texts of a policy's description apart from its headlines, which a publish batch shows of the policy that it
/// signs beside its other documents, and which [`description`] puts together for a policy alone.
pub(super) struct Told {
    /// The change sentence ([`change`]).
    pub(super) sentence: Option<Text>,
    /// The open values ([`open`]), which the description holds as its change.
    pub(super) open: Option<Text>,
    /// The rows of the document and its comparison.
    pub(super) rows: Vec<Detail>,
    /// Where the document stands against the stored policy ([`applies`]).
    pub(super) applies: Text,
}

/// The texts of the description of a policy. The open values are the tenant when [`TenantHold::open`] opens it and
/// the console URLs of a move ([`open`]).
pub(super) fn told(facts: &Facts<'_>) -> Told {
    Told {
        sentence: change(facts),
        open: open(facts),
        rows: details(facts),
        applies: applies(facts).text(),
    }
}

/// Builds the description of a policy alone, which a plain `sign` shows. A publish batch builds its own from the same
/// parts, so a refusal of this one never refuses a batch.
///
/// It opens with the headlines, and the reason is the first of them that widens power
/// ([`Ordered::reason`]). The details start with the change sentence and where the
/// document stands against the stored policy, and then hold what the document is and every row of the comparison.
///
/// # Errors
///
/// [`Refusal::Description`] when a text breaks the rules of a description, which is a bug of this describer.
pub(super) fn description(described: &Described) -> Result<Description, Refusal> {
    let headlines: Ordered = order(Vec::new(), vec![described.headlines.clone()], Vec::new());
    let details = described
        .sentence
        .iter()
        .map(|sentence| Detail::labelled("what changed", sentence.clone()))
        .chain([Detail::labelled(
            "what this applies",
            described.applies.clone(),
        )])
        .chain(described.rows.iter().cloned())
        .collect();
    Description::new(
        headlines.reason(),
        Text::fixed("Policy"),
        headlines.into_lines(),
        described.open.clone(),
        details,
    )
}

/// The values of a policy that the owner compares (signer.md, "Approval headlines", items 5 and 6 of the open values):
/// its tenant when [`TenantHold::open`] opens it, and the old and the new `console_url` when the console changes.
/// `None` when it holds neither.
fn open(facts: &Facts<'_>) -> Option<Text> {
    let values: Vec<Text> = facts
        .tenant
        .open(&facts.doc.tenant)
        .into_iter()
        .chain(console(facts))
        .collect();
    (!values.is_empty()).then(|| joined(" ", values))
}

/// The old and the new `console_url` of a change, with what the move costs the owner, or `None` when the console stays.
fn console(facts: &Facts<'_>) -> Option<Text> {
    let stored = facts.stored?;
    if !console_moves(stored, facts.doc) {
        return None;
    }
    let sentence = match (stored.console_url(), facts.doc.console_url()) {
        (Some(was), Some(now)) => Text::join([
            Text::fixed("The console URL changes from "),
            escape(was),
            Text::fixed(" to "),
            escape(now),
            Text::fixed("."),
        ]),
        (None, Some(now)) => Text::join([
            Text::fixed("The console URL is now "),
            escape(now),
            Text::fixed(", where none was named."),
        ]),
        (Some(was), None) => Text::join([
            Text::fixed("The console URL "),
            escape(was),
            Text::fixed(" is no longer named."),
        ]),
        // `console_moves` is false for 2 absent URLs, so no move reaches this arm.
        (None, None) => return None,
    };
    Some(warned(sentence, facts.doc.console_url()))
}

/// What the document is against the stored policy: its version, where it stands and what it needs, or why it is
/// described in full.
fn applies(facts: &Facts<'_>) -> Line {
    let doc = facts.doc;
    let start = [
        Line::fixed("This applies version "),
        Line::number(doc.version),
        Line::fixed(" of the policy"),
    ];
    let rest = match &facts.against {
        None if doc.version == FIRST_VERSION => vec![
            Line::fixed(
                " in full, because no policy is stored here to compare it with, and it needs at least ",
            ),
            Line::number(doc.admin_threshold),
            Line::fixed(" of its own "),
            Line::number(doc.admin_keys.len()),
            Line::fixed(
                " admin keys and the threshold of the keys that the tenant was enrolled with.",
            ),
        ],
        // Only a first document is checked by its own keys. A later one is checked by the head before it, so what it
        // needs is not in the document, and no count is claimed.
        None => vec![Line::fixed(
            " in full, because no policy is stored here to compare it with, and the signatures it needs are set by a version that this device has not seen.",
        )],
        Some(against) => vec![
            Line::fixed(", "),
            position(against),
            Line::fixed(", and it needs "),
            against.need.line_of_stored(),
            Line::fixed(" to sign it."),
        ],
    };
    Line::join(start.into_iter().chain(rest))
}

/// Where the document stands against the stored policy, as a clause.
fn position(against: &Against) -> Line {
    let stored = Line::number(against.version);
    match against.standing {
        Step::Next => Line::join([Line::fixed("which follows the stored version "), stored]),
        Step::Level => Line::join([
            Line::fixed("which has the version of the stored policy, "),
            stored,
        ]),
        Step::Behind => Line::join([
            Line::fixed("which is older than the stored version "),
            stored,
        ]),
    }
}

/// The change sentence. The owner reads this and not the details, which the prompt collapses, so the keys that come in
/// and the roles that reach root are named here, whether or not a policy is stored.
fn change(facts: &Facts<'_>) -> Option<Text> {
    match &facts.against {
        Some(against) => Some(compared(facts.report, against)),
        None => unstored(facts.report, flags(facts.report)),
    }
}

/// The roles that reach root, which the change sentence flags whether or not they changed.
fn flags(report: &Report) -> Option<Text> {
    report.naming(Action::Flagged, " It flags ", " as reaching root.")
}

/// What a document with no stored policy brings in. Everything in it is new to this machine, so the sentence says how
/// many keys the list names, names them in 1 sentence and then gives a sentence each for the keys that have 1, which the
/// count leaves out, and gives the flags. `None` when it has none of these.
fn unstored(report: &Report, flags: Option<Text>) -> Option<Text> {
    let count = report.noted_keys(Action::Added);
    let listed = report.noted(Action::Added);
    let keys = (!listed.is_empty()).then(|| {
        Text::join([
            Text::fixed(" It brings in "),
            number(count),
            Text::fixed(if count == 1 { " key: " } else { " keys: " }),
            sentence_list(listed),
            Text::fixed("."),
        ])
    });
    let told = report.told(Action::Added);
    let mut parts: Vec<Text> = keys.into_iter().chain(told).chain(flags).collect();
    if parts.is_empty() {
        return None;
    }
    parts.insert(
        0,
        Text::fixed(
            "Nothing is stored on this Mac to compare it with, so everything in it is new.",
        ),
    );
    Some(Text::join(parts))
}

/// What a document that is described against the stored policy changes, and what the change needs.
fn compared(report: &Report, against: &Against) -> Text {
    let stored = Text::join([Text::fixed("the stored version "), number(against.version)]);
    let needs = Text::join([
        Text::fixed(" It needs "),
        against.need.text(),
        Text::fixed("."),
    ]);
    Text::join([changes(report, &stored), needs])
}

/// What a document changed against the document that `was` names, such as `the stored version 3`: the kinds of change
/// strongest first, the recovery keys that come in and go out with the recovery key's signature that they need, the
/// other keys that come in and go out, a sentence for each revoked host key that stops being revoked, which needs the
/// admin threshold of `was`, the delegations that widen, a console URL as it was and as it is, and the roles that reach
/// root. It is the change sentence of a description against a stored policy, and of a version that `follow` crossed,
/// so that the owner reads both alike.
pub(super) fn changes(report: &Report, was: &Text) -> Text {
    let summary = if report.is_empty() {
        Text::join([
            Text::fixed("Nothing differs from "),
            was.clone(),
            Text::fixed("."),
        ])
    } else {
        Text::join([
            Text::fixed("Compared with "),
            was.clone(),
            Text::fixed(", this changes "),
            sentence_list(report.clauses()),
            Text::fixed("."),
        ])
    };
    let adds = report.naming(Action::Added, " It adds ", ".");
    let told = report.told(Action::Added);
    let removes = report.naming(Action::Removed, " It removes ", ".");
    let drops = report
        .told_of(Kind::RevokedHostKeys, Action::Removed)
        .into_iter()
        .map(|stops| {
            Text::join([
                Text::fixed(" "),
                stops,
                Text::fixed(", which needs the admin threshold of "),
                was.clone(),
                Text::fixed("."),
            ])
        });
    let widens = report.naming(Action::Changed, " It widens ", ".");
    let changed = report.told(Action::Changed);
    Text::join(
        [Some(summary), report.recovery(), adds, told, removes]
            .into_iter()
            .flatten()
            .chain(drops)
            .chain([widens, changed, flags(report)].into_iter().flatten()),
    )
}

fn details(facts: &Facts<'_>) -> Vec<Detail> {
    let doc = facts.doc;
    let mut details = vec![
        Detail::labelled("tenant", account_name(&doc.tenant)),
        Detail::labelled("version", number(doc.version)),
    ];
    if let Some(against) = &facts.against {
        details.push(Detail::labelled("stored version", number(against.version)));
    }
    details.extend([
        Detail::labelled("expires", signed_moment(doc.expires)),
        Detail::labelled("routine CA run by", operator_name(doc.vendor_operated())),
        Detail::labelled("document hash", escape(&facts.hash)),
    ]);
    if let Some(against) = &facts.against {
        details.push(Detail::labelled("signatures needed", against.need.text()));
    }
    details.extend(facts.report.details());
    details
}
