//! The words of the description: what the owner reads at the top of the prompt, in the change sentence and in the details.

use super::host_cert::kept;
use super::report::Report;
use crate::change::{Action, ChangeKind, operator_name};
use crate::description::{Description, Detail};
use crate::grants::Doc;
use crate::headline::{Line, Name};
use crate::refusal::Refusal;
use crate::show::{account_name, key, number, sentence_list};
use crate::text::{Text, escape};
use crate::utc::signed_moment;

/// How a document stands against the grants document that the app holds for its server (signer.md, "Bundles"). Only a
/// base that the document follows or replaces is compared with, and anything else is described in full. It is the one
/// answer of which document is the base, and the describer compares with the base that it holds and with no other.
#[derive(Debug, Clone, Copy)]
pub(super) enum Against<'a> {
    /// The document has no base, so everything in it is new.
    InFull(NoBase),
    /// The document is compared with its base.
    Compared { base: &'a Doc, relation: Relation },
}

impl<'a> Against<'a> {
    /// The document that the description compares with, if there is one.
    pub(super) fn base(self) -> Option<&'a Doc> {
        match self {
            Self::Compared { base, .. } => Some(base),
            Self::InFull(_) => None,
        }
    }
}

/// Why a document has no base.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NoBase {
    /// The app holds no grants document for the server.
    Unstored,
    /// The app holds the version `stored`, which the document neither follows nor replaces.
    Unrelated { stored: u64 },
    /// The app holds the version `stored`, an owner document that has the document's version and `previous`. A bundle
    /// replaces only a delegated document, so a host that has applied it takes the document over its own base, which
    /// is not this one.
    Owner { stored: u64 },
}

/// How a document relates to its base.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Relation {
    /// The document's `previous` is the hash of the base.
    Follows,
    /// The document has the version and the `previous` of the base, so it replaces the base on a host.
    Replaces,
}

/// What the description says, gathered by the describer.
pub(super) struct Facts<'a> {
    pub(super) doc: &'a Doc,
    /// The hash of the bytes that the key signs, as a document spells a hash.
    pub(super) hash: String,
    pub(super) against: Against<'a>,
    pub(super) report: &'a Report,
}

/// Builds the description of a grants document.
///
/// The reason holds the server and the strongest kind of change. A server name has at most 64 characters, and the longest
/// noun of a kind has 26, so it stays inside [`crate::REASON_LIMIT`] whatever the document says. The headline says where
/// the document stands against the stored one. The change sentence leads with the strongest kind of change, then the
/// others in order, names the recovery keys that come in and go out with the signature that they need, says that a
/// change of the threshold needs that signature too when the base has a recovery key, names the other keys that come in
/// and go out and flags the ways into root that come in. With no base it says instead that everything
/// is new, and counts and names the keys and the ways into root. The details hold what the document is and then every
/// row of the comparison.
///
/// # Errors
///
/// [`Refusal::Description`] when a text breaks the rules of a description, which is a bug of this describer.
pub(super) fn description(facts: &Facts<'_>) -> Result<Description, Refusal> {
    Description::new(
        reason(facts),
        Text::fixed("Grants"),
        vec![headline(facts)?],
        Some(change(facts)),
        details(facts),
    )
}

fn reason(facts: &Facts<'_>) -> Text {
    let ending = match (facts.against, facts.report.strongest()) {
        (Against::InFull(_), _) => Text::fixed(" in full"),
        (Against::Compared { .. }, None) => Text::fixed(", changing nothing"),
        (Against::Compared { .. }, Some(kind)) => {
            Text::join([Text::fixed(", changing "), Text::fixed(kind.noun())])
        }
    };
    Text::join([
        Text::fixed("apply grants for "),
        escape(&facts.doc.server),
        ending,
    ])
}

fn headline(facts: &Facts<'_>) -> Result<Line, Refusal> {
    let doc = facts.doc;
    Ok(Line::join([
        Line::fixed("This applies version "),
        Line::number(doc.version),
        Line::fixed(" of the grants for server "),
        Line::name(&Name::server(&doc.server)?),
        position(facts.against),
    ]))
}

/// Where the document stands against the stored one, as the end of the headline.
fn position(against: Against<'_>) -> Line {
    match against {
        Against::InFull(NoBase::Unstored) => Line::fixed(
            ", in full, because no grants document for this server is stored here to compare it with.",
        ),
        Against::InFull(NoBase::Unrelated { stored }) => Line::join([
            Line::fixed(", in full, because the stored version "),
            Line::number(stored),
            Line::fixed(
                " is neither the document that it follows nor one that it replaces, so there is nothing to compare it with.",
            ),
        ]),
        Against::InFull(NoBase::Owner { stored }) => Line::join([
            Line::fixed(", in full, because the stored version "),
            Line::number(stored),
            Line::fixed(
                " is an owner document, which has this version and follows the same document but is not replaced by it, so there is nothing to compare it with.",
            ),
        ]),
        Against::Compared {
            base,
            relation: Relation::Follows,
        } => Line::join([
            Line::fixed(", which follows the stored version "),
            Line::number(base.version),
            Line::fixed("."),
        ]),
        Against::Compared {
            base,
            relation: Relation::Replaces,
        } => Line::join([
            Line::fixed(", which replaces the stored delegated version "),
            Line::number(base.version),
            Line::fixed(", because it has that version and follows the same document."),
        ]),
    }
}

/// The change sentence. The owner reads this and not the details, which the prompt collapses, so the keys that come in
/// and the ways into root are named here, whether or not the document has a base.
fn change(facts: &Facts<'_>) -> Text {
    let report = facts.report;
    match facts.against {
        Against::Compared { base, .. } => compared(report, base, facts.doc),
        Against::InFull(why) => in_full(report, why),
    }
}

/// What a document with no base brings in. Everything in it is new to this machine, so the sentence says how many keys
/// and ways into root come in, and names them.
fn in_full(report: &Report, why: NoBase) -> Text {
    let reason = match why {
        NoBase::Unstored => {
            "Nothing is stored on this Mac to compare it with, so everything in it is new."
        }
        NoBase::Unrelated { .. } | NoBase::Owner { .. } => {
            "Nothing stored on this Mac is what it follows or replaces, so everything in it is new."
        }
    };
    let keys = counted_sentence(
        " It brings in ",
        ("key", "keys"),
        report.noted(Action::Added),
    );
    let roots = counted_sentence(
        " It opens ",
        (
            "way in to an account that reaches root",
            "ways in to accounts that reach root",
        ),
        report.noted(Action::Flagged),
    );
    Text::join(
        [Some(Text::fixed(reason)), keys, roots]
            .into_iter()
            .flatten(),
    )
}

/// A sentence that counts `items` and names them, with `noun` as the singular and the plural, or nothing when there are
/// none.
fn counted_sentence(
    start: &'static str,
    noun: (&'static str, &'static str),
    items: Vec<Text>,
) -> Option<Text> {
    let count = items.len();
    (count > 0).then(|| {
        Text::join([
            Text::fixed(start),
            number(count),
            Text::fixed(" "),
            Text::fixed(if count == 1 { noun.0 } else { noun.1 }),
            Text::fixed(": "),
            sentence_list(items),
            Text::fixed("."),
        ])
    })
}

/// What a document `doc` that is described against its `base`, the stored version, changes.
fn compared(report: &Report, base: &Doc, doc: &Doc) -> Text {
    let stored = number(base.version);
    let summary = if report.is_empty() {
        Text::join([
            Text::fixed("Nothing differs from the stored version "),
            stored,
            Text::fixed("."),
        ])
    } else {
        Text::join([
            Text::fixed("Compared with the stored version "),
            stored,
            Text::fixed(", this changes "),
            sentence_list(report.clauses()),
            Text::fixed("."),
        ])
    };
    let adds = report.naming(Action::Added, " It adds ", ".");
    let removes = report.naming(Action::Removed, " It removes ", ".");
    let flags = report.naming(Action::Flagged, " It flags ", " as reaching root.");
    let recovery = report
        .recovery()
        .or_else(|| threshold_against_recovery(base, doc));
    Text::join(
        [Some(summary), recovery, adds, removes, flags]
            .into_iter()
            .flatten(),
    )
}

/// The sentence for a change of the admin threshold that keeps the recovery keys of a `base` that has one, or nothing
/// otherwise. Such a change is against the recovery keys, because a raised threshold outvotes them, so it needs a
/// recovery key's signature (bundle.md, "Version, chain and hash"), and a grants description says no other way what a
/// change needs.
fn threshold_against_recovery(base: &Doc, doc: &Doc) -> Option<Text> {
    (base.admin_threshold != doc.admin_threshold && !base.recovery_keys.is_empty()).then(|| {
        Text::fixed(" This change of the admin threshold needs a recovery key's signature.")
    })
}

fn details(facts: &Facts<'_>) -> Vec<Detail> {
    let doc = facts.doc;
    let mut details = vec![
        Detail::labelled("tenant", account_name(&doc.tenant)),
        Detail::labelled("server", escape(&doc.server)),
        Detail::labelled("version", number(doc.version)),
    ];
    if let Some(base) = facts.against.base() {
        details.push(Detail::labelled("stored version", number(base.version)));
    }
    details.extend([
        Detail::labelled("expires", signed_moment(doc.expires)),
        Detail::labelled(
            "confirm by",
            doc.confirm_by
                .map_or_else(|| Text::fixed("none"), signed_moment),
        ),
        Detail::labelled("routine CA run by", operator_name(doc.vendor_operated())),
        Detail::labelled("host certificate", host_certificate(doc)),
        Detail::labelled("document hash", escape(&facts.hash)),
    ]);
    details.extend(facts.report.details());
    details
}

/// What the document says about the host's certificate: the key that it certifies, that the host keeps the certificate it
/// has, or nothing.
fn host_certificate(doc: &Doc) -> Text {
    match (&doc.host_cert, doc.host_cert_keep) {
        (Some(cert), _) => Text::join([Text::fixed("certifies the key "), key(&cert.key)]),
        (None, true) => kept(),
        (None, false) => Text::fixed("none"),
    }
}
