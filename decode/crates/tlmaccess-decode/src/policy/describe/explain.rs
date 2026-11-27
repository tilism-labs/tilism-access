//! The words of the description: what the owner reads at the top of the prompt, in the change sentence and in the details.

use super::need::Need;
use super::report::{Action, Kind, Report};
use crate::change::{ChangeKind, operator_name};
use crate::description::{Description, Detail};
use crate::head::Step;
use crate::policy::Doc;
use crate::refusal::Refusal;
use crate::show::{number, sentence_list};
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
    /// `None` when no policy is stored.
    pub(super) against: Option<Against>,
    pub(super) report: &'a Report,
}

/// Builds the description of a policy.
///
/// The reason holds the version and the strongest kind of change, which are a number and a fixed phrase, so that it
/// stays inside [`crate::REASON_LIMIT`] whatever the document says. The headline says where the document stands against
/// the stored policy. The change sentence leads with the strongest kind of change, then the others in order, names the
/// recovery keys that come in and go out with the signature that they need, the keys that come in, the keys that a host
/// stops holding, the delegations that widen and the roles that reach root, and says what the change needs. With no
/// stored policy it says instead that everything is new, and names the keys that can sign or read and the roles that
/// reach root. The details hold what the document is and then every row of the comparison.
///
/// # Errors
///
/// [`Refusal::Description`] when a text breaks the rules of a description, which is a bug of this describer.
pub(super) fn description(facts: &Facts<'_>) -> Result<Description, Refusal> {
    Description::new(
        reason(facts),
        Text::fixed("Policy"),
        vec![headline(facts)],
        change(facts),
        details(facts),
    )
}

fn reason(facts: &Facts<'_>) -> Text {
    let ending = match (&facts.against, facts.report.strongest()) {
        (None, _) => Text::fixed(" in full"),
        (Some(_), None) => Text::fixed(", which changes nothing"),
        (Some(_), Some(kind)) => {
            Text::join([Text::fixed(", which changes "), Text::fixed(kind.noun())])
        }
    };
    Text::join([
        Text::fixed("apply policy version "),
        number(facts.doc.version),
        ending,
    ])
}

fn headline(facts: &Facts<'_>) -> Text {
    let doc = facts.doc;
    let start = [
        Text::fixed("This applies version "),
        number(doc.version),
        Text::fixed(" of the policy for "),
        escape(&doc.tenant),
    ];
    let rest = match &facts.against {
        None if doc.version == FIRST_VERSION => vec![
            Text::fixed(
                " in full, because no policy is stored here to compare it with, and it needs at least ",
            ),
            number(doc.admin_threshold),
            Text::fixed(" of its own "),
            number(doc.admin_keys.len()),
            Text::fixed(
                " admin keys and the threshold of the keys that the tenant was enrolled with.",
            ),
        ],
        // Only a first document is checked by its own keys. A later one is checked by the head before it, so what it
        // needs is not in the document, and no count is claimed.
        None => vec![Text::fixed(
            " in full, because no policy is stored here to compare it with, and the signatures it needs are set by a version that this device has not seen.",
        )],
        Some(against) => vec![
            Text::fixed(", "),
            position(against),
            Text::fixed(", and it needs "),
            against.need.text_of_stored(),
            Text::fixed(" to sign it."),
        ],
    };
    Text::join(start.into_iter().chain(rest))
}

/// Where the document stands against the stored policy, as a clause.
fn position(against: &Against) -> Text {
    let stored = number(against.version);
    match against.standing {
        Step::Next => Text::join([Text::fixed("which follows the stored version "), stored]),
        Step::Level => Text::join([
            Text::fixed("which has the version of the stored policy, "),
            stored,
        ]),
        Step::Behind => Text::join([
            Text::fixed("which is older than the stored version "),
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
        Detail::labelled("tenant", escape(&doc.tenant)),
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
