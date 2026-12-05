//! The order of an approval's headlines, the fold of its narrowing changes and the OS prompt's reason, each with 1
//! owner here (signer.md, "Approval headlines").

use std::cmp::Ordering;
use std::collections::HashSet;

use super::Line;
use crate::description::REASON_LIMIT;
use crate::text::{Text, escape};

/// The narrowing headlines that stay before the rest fold (signer.md, "Approval headlines").
const SHOWN: usize = 4;

/// The fewest narrowing headlines that the fold hides, because a fold of 1 would hide it behind a line that takes the
/// same room (signer.md, "Approval headlines").
const FOLDS_AT_LEAST: usize = 2;

/// What ends a reason that was cut to fit, which ends with no period because a reason may not.
const CUT: &str = " [...]";

/// The 1 headline of an approval whose documents change nothing, because a description holds at least 1.
const NOTHING: &str = "This changes nothing that anyone can do";

/// The class of a change (signer.md, "Approval headlines", the 4 steps).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Widens,
    Narrows,
    Neutral,
}

/// 1 headline of a document: what 1 class of change to 1 field does for 1 subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Headline {
    /// The JSON key of the field that the change is to, which sorts the headlines of 1 document in canonical order.
    field: &'static str,
    /// What the headline names its subject, which sorts the headlines of 1 field.
    subject: Line,
    /// The place of the subject's entry in its field, for headlines that share a subject.
    place: usize,
    class: Class,
    /// Whether the change may fold, which a narrowing change may unless it is held to the head's threshold or is
    /// against the recovery keys.
    may_fold: bool,
    line: Line,
}

impl Headline {
    /// A headline of `class`, where `None` is a change that no step of signer.md's classes judged, which widens power
    /// (step 4), so that no change folds or reads as a rename because a describer did not judge it.
    #[must_use]
    pub fn new(
        field: &'static str,
        subject: Line,
        place: usize,
        class: Option<Class>,
        line: Line,
    ) -> Self {
        let class = class.unwrap_or(Class::Widens);
        Self {
            field,
            subject,
            place,
            class,
            may_fold: class == Class::Narrows,
            line,
        }
    }

    /// The same headline for a change that `policydoc.md`'s "How many signatures a change needs" holds to the head's
    /// `admin_threshold`, or that is against the recovery keys, which never folds and never counts among the 4 that
    /// stay, because those are the changes that a thief would hide.
    #[must_use]
    pub fn never_folds(self) -> Self {
        Self {
            may_fold: false,
            ..self
        }
    }

    /// The class of the change.
    #[must_use]
    pub const fn class(&self) -> Class {
        self.class
    }

    /// The order within 1 document: by field, then by subject byte by byte, then by entry place.
    fn by_place(&self, other: &Self) -> Ordering {
        (self.field, self.subject.as_str(), self.place).cmp(&(
            other.field,
            other.subject.as_str(),
            other.place,
        ))
    }

    /// The order of the fold, across every document: as [`Self::by_place`], and then by the line's own bytes, so that
    /// no headline's place in the request decides which stay.
    fn by_fold(&self, other: &Self) -> Ordering {
        self.by_place(other)
            .then_with(|| self.line.as_str().cmp(other.line.as_str()))
    }
}

/// 1 line of item 1, the lines of a change that drops a key that signs records, with its class. Its words are
/// `revocation.md`'s and it never folds, but a line that gives access back widens power as a document's headline
/// does (signer.md, "Approval headlines", step 1), so it can lead the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DropLine {
    class: Class,
    line: Line,
    /// The line in the form of a verb phrase, for a line that can lead the reason. `revocation.md`'s words of such a
    /// line are a statement ("the key K regains ..."), which no OS prompt reads after "Tilism Access is trying to".
    /// Every other line leads as it is written.
    reason: Option<Line>,
}

impl DropLine {
    pub(crate) const fn new(class: Class, line: Line) -> Self {
        Self {
            class,
            line,
            reason: None,
        }
    }

    /// A line that gives access back, whose `reason` is the same words as a verb phrase, such as "let the key K regain
    /// ...".
    pub(crate) const fn giving(line: Line, reason: Line) -> Self {
        Self {
            class: Class::Widens,
            line,
            reason: Some(reason),
        }
    }

    /// The line's words as the batch lists them.
    pub(crate) fn as_str(&self) -> &str {
        self.line.as_str()
    }

    /// What the reason takes from the line when it leads.
    fn lead(&self) -> &Line {
        self.reason.as_ref().unwrap_or(&self.line)
    }
}

/// The headlines of an approval in signer.md's order, and which of them the OS prompt's reason names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Ordered {
    lines: Vec<Line>,
    /// What the reason is made from: the first headline that widens power, or the first line when none does. The Touch
    /// ID dialog shows only the reason, so a reason taken by field order could name a rename while the same signature
    /// adds a key.
    lead: Option<Line>,
}

impl Ordered {
    /// The OS prompt's reason: [`reason_from`] with the first widening headline in the place of the first headline.
    pub(crate) fn reason(&self) -> Text {
        reason_of(self.lead.as_ref(), self.lines.len())
    }

    /// The headlines, in order.
    pub(crate) fn into_lines(self) -> Vec<Line> {
        self.lines
    }
}

/// The headlines of an approval in signer.md's order: `item1`, the lines of a change that drops a key that signs records,
/// as `revocation.md` fixes them; then each document's headlines in the order of the request's chunks, each document's
/// sorted by [`Headline::by_place`]; then each followed version's, from the lowest; then the fold. Of the narrowing
/// headlines of the documents and the followed versions that may fold, all stay when they are at most 5, and otherwise
/// the first 4 by field and subject stay where they stand and the rest become "and N more narrowing changes". `item1`
/// never folds, because `revocation.md` shows each of its lines. An approval with no headline at all opens with
/// [`NOTHING`].
///
/// The reason's headline is the first of item 1's, the documents' and the followed versions' that widens power, in that
/// order, and the approval's first line when none does, so a dropped key's entry that regains a login leads the reason
/// over a document's widening. A line of item 1 that widens leads in its own verb phrase ([`DropLine::giving`]), as
/// every other reason reads after "Tilism Access is trying to".
pub(crate) fn order(
    item1: Vec<DropLine>,
    documents: Vec<Vec<Headline>>,
    followed: Vec<Vec<Headline>>,
) -> Ordered {
    let headlines: Vec<Headline> = documents
        .into_iter()
        .chain(followed)
        .flat_map(|mut document| {
            document.sort_by(Headline::by_place);
            document
        })
        .collect();
    let mut pool: Vec<(usize, &Headline)> = headlines
        .iter()
        .enumerate()
        .filter(|(_, headline)| headline.may_fold)
        .collect();
    pool.sort_by(|(_, a), (_, b)| a.by_fold(b));
    let hidden = if pool.len() >= SHOWN + FOLDS_AT_LEAST {
        pool.split_off(SHOWN)
    } else {
        Vec::new()
    };
    let folded: HashSet<usize> = hidden.into_iter().map(|(at, _)| at).collect();
    let more = folded.len();
    let kept: Vec<Headline> = headlines
        .into_iter()
        .enumerate()
        .filter(|(at, _)| !folded.contains(at))
        .map(|(_, headline)| headline)
        .collect();
    let widens = |class: Class| class == Class::Widens;
    let widening = (item1.iter().find(|item| widens(item.class)))
        .map(|item| item.lead().clone())
        .or_else(|| {
            let headline = kept.iter().find(|headline| widens(headline.class));
            headline.map(|headline| headline.line.clone())
        });
    let mut lines: Vec<Line> = item1.into_iter().map(|item| item.line).collect();
    lines.extend(kept.into_iter().map(|headline| headline.line));
    if more > 0 {
        lines.push(Line::join([
            Line::fixed("and "),
            Line::number(more),
            Line::fixed(" more narrowing changes"),
        ]));
    }
    if lines.is_empty() {
        lines.push(Line::fixed(NOTHING));
    }
    let lead = widening.or_else(|| lines.first().cloned());
    Ordered { lines, lead }
}

/// The OS prompt's reason, the phrase after "Tilism Access is trying to": the first headline with its first letter
/// lowered and a final period dropped, when that is a phrase that the prompt takes (a lowercase start and no final
/// period), cut to fit [`REASON_LIMIT`] characters at a word, and otherwise "approve 1 change" or "approve N changes"
/// by the number of headlines. So a reason never refuses a description whose headlines are good, and a long widening
/// still names who gains in the dialog, which shows only the reason. It is the reason of a fixed form, whose
/// headlines carry no class, and headlines that [`order`] built take theirs from [`Ordered::reason`].
pub(crate) fn reason_from(headlines: &[Line]) -> Text {
    reason_of(headlines.first(), headlines.len())
}

/// The reason named by `lead`, 1 of `count` headlines, or the count form.
fn reason_of(lead: Option<&Line>, count: usize) -> Text {
    lead.and_then(|lead| as_reason(lead.as_str()))
        .unwrap_or_else(|| {
            let noun = if count == 1 { " change" } else { " changes" };
            Text::join([
                Text::fixed("approve "),
                escape(&count.to_string()),
                Text::fixed(noun),
            ])
        })
}

/// `line` as a reason, or `None` when it can't be one, which a line with no space to cut at within the limit can't.
fn as_reason(line: &str) -> Option<Text> {
    let line = line.strip_suffix('.').unwrap_or(line);
    let mut chars = line.chars();
    let first = chars.next()?.to_ascii_lowercase();
    let phrase = escape(&format!("{first}{}", chars.as_str()));
    if !first.is_ascii_lowercase() || phrase.as_str().ends_with('.') {
        return None;
    }
    if phrase.as_str().len() <= REASON_LIMIT {
        return Some(phrase);
    }
    let words = phrase.words_within(REASON_LIMIT - CUT.len())?;
    Some(Text::join([words, Text::fixed(CUT)]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headline(field: &'static str, subject: &'static str, class: Option<Class>) -> Headline {
        Headline::new(field, Line::fixed(subject), 0, class, Line::fixed(subject))
    }

    fn lines(lines: &[Line]) -> Vec<&str> {
        lines.iter().map(Line::as_str).collect()
    }

    /// The lines in byte order, for a test of which lines stay and not of where.
    fn sorted(lines: &[Line]) -> Vec<&str> {
        let mut got = self::lines(lines);
        got.sort_unstable();
        got
    }

    #[test]
    fn the_fold_hides_2_or_more_set_by_the_documents_never_a_widening_or_held_change() {
        type Row = (&'static str, Vec<Vec<Headline>>, &'static [&'static str]);
        const FOLD: &str = "and 2 more narrowing changes";
        let narrows = |subject| headline("agents", subject, Some(Class::Narrows));
        let first = vec![narrows("a"), narrows("e"), narrows("c")];
        let second = vec![
            narrows("f"),
            narrows("b"),
            narrows("d"),
            headline("admin_keys", "z", Some(Class::Narrows)).never_folds(),
            headline("hosts", "w", Some(Class::Widens)),
        ];
        let five = vec![
            narrows("e"),
            narrows("a"),
            narrows("d"),
            narrows("b"),
            narrows("c"),
        ];
        let rows: [Row; 3] = [
            (
                "6 narrowings, a held one and a widening",
                vec![first.clone(), second.clone()],
                &["a", FOLD, "b", "c", "d", "w", "z"],
            ),
            (
                "the same in the other order",
                vec![second, first],
                &["a", FOLD, "b", "c", "d", "w", "z"],
            ),
            ("5 narrowings", vec![five], &["a", "b", "c", "d", "e"]),
        ];
        for (name, documents, want) in rows {
            let got = order(Vec::new(), documents, Vec::new()).into_lines();
            assert_eq!(sorted(&got), want, "{name}");
            let folds = want.contains(&FOLD);
            assert_eq!(got.last().map(Line::as_str) == Some(FOLD), folds, "{name}");
        }
    }

    #[test]
    fn a_change_that_no_step_judged_widens_and_never_folds() {
        let unjudged: Vec<Headline> = ["a", "b", "c", "d", "e"]
            .into_iter()
            .map(|subject| headline("grants", subject, None))
            .collect();
        assert!(unjudged.iter().all(|line| line.class() == Class::Widens));
        let got = order(Vec::new(), vec![unjudged], Vec::new()).into_lines();
        assert_eq!(lines(&got), ["a", "b", "c", "d", "e"]);
    }

    #[test]
    fn the_order_is_item_1_then_each_document_by_field_and_subject_then_the_followed_versions() {
        let document = vec![
            headline("hosts", "b", Some(Class::Widens)),
            headline("agents", "z", Some(Class::Widens)),
            headline("hosts", "a", Some(Class::Neutral)),
        ];
        let followed = vec![headline("agents", "y", Some(Class::Widens))];
        let got = order(
            vec![DropLine::new(Class::Narrows, Line::fixed("dropped"))],
            vec![document],
            vec![followed],
        )
        .into_lines();
        assert_eq!(lines(&got), ["dropped", "z", "a", "b", "y"]);
        assert_eq!(
            lines(&order(Vec::new(), Vec::new(), Vec::new()).into_lines()),
            [NOTHING]
        );
    }

    /// The Touch ID dialog shows only the reason, so it names the widest change and never the first by field order.
    #[test]
    fn the_reason_names_the_first_widening_headline_and_the_first_line_when_none_widens() {
        let line = |field, words: &'static str, class| {
            Headline::new(
                field,
                Line::fixed("laptop"),
                0,
                Some(class),
                Line::fixed(words),
            )
        };
        let rename = line(
            "admin_keys",
            "Rename laptop's admin key to desk",
            Class::Neutral,
        );
        let emergency = line(
            "break_glass",
            "Add emergency key SHA256:x for every server",
            Class::Widens,
        );
        let dropped = |class, words| DropLine::new(class, Line::fixed(words));
        let rows = [
            (
                "a rename and an emergency key",
                Vec::new(),
                vec![rename.clone(), emergency.clone()],
                "add emergency key SHA256:x for every server",
            ),
            (
                "a rename and a narrowing",
                Vec::new(),
                vec![rename, line("hosts", "Remove host s1", Class::Narrows)],
                "rename laptop's admin key to desk",
            ),
            (
                "a dropped key's entry that regains a login, after 1 that loses it, and an emergency key",
                vec![
                    dropped(
                        Class::Narrows,
                        "the key SHA256:y loses every login it gives again.",
                    ),
                    DropLine::giving(
                        Line::fixed("the key SHA256:z regains every login it gives."),
                        Line::fixed("let the key SHA256:z regain every login it gives"),
                    ),
                ],
                vec![emergency],
                "let the key SHA256:z regain every login it gives",
            ),
        ];
        for (name, item1, document, want) in rows {
            let got = order(item1, vec![document], Vec::new());
            assert_eq!(got.reason().as_str(), want, "{name}");
        }
    }

    #[test]
    fn the_reason_is_the_first_headline_cut_at_a_word_to_fit_and_a_count_when_it_is_no_phrase() {
        let login: &'static str = Box::leak(
            format!(
                "Log you in as deploy@s1 and deploy@s2 for 12 hours, with any command, from any address, with permit-pty (SHA256:{})",
                "A".repeat(43)
            )
            .into_boxed_str(),
        );
        let rows: [(&[&'static str], &str); 5] = [
            (&["Read your account"], "read your account"),
            (&["Sign 1 browser in.", "Other"], "sign 1 browser in"),
            (&["3 servers lose access"], "approve 1 change"),
            (
                &[login, "Other"],
                "log you in as deploy@s1 and deploy@s2 for 12 hours, with any command, from any address, with permit-pty [...]",
            ),
            (&["Ends with 2 periods.."], "approve 1 change"),
        ];
        for (headlines, want) in rows {
            let headlines: Vec<Line> = headlines.iter().copied().map(Line::fixed).collect();
            assert_eq!(reason_from(&headlines).as_str(), want, "{headlines:?}");
        }
    }
}
