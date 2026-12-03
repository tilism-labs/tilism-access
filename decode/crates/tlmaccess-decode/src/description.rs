//! What the owner reads before a signature: the 1 shape every describer returns and the Mac app shows. It mirrors
//! `Description` and `DetailField` of the app's `AppCore` 1 for 1, and the `UniFFI` crate maps it without logic of its own.

use crate::headline::Line;
use crate::refusal::{Field, Refusal, TextFault};
use crate::text::{Text, is_printable_ascii};

/// The most characters of a reason. macOS truncates a longer prompt line, and the rule says "near 100".
pub const REASON_LIMIT: usize = 120;

/// 1 labelled raw field for the details view, such as ("server", "s2.example.org").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detail {
    label: Text,
    value: Text,
}

impl Detail {
    #[must_use]
    pub fn new(label: Text, value: Text) -> Self {
        Self { label, value }
    }

    /// A row whose label is the describer's own phrase, as every label is. Only the value can hold text of the request,
    /// so only it is [`Text`] that the caller has escaped.
    pub(crate) fn labelled(label: &'static str, value: Text) -> Self {
        Self::new(Text::fixed(label), value)
    }

    /// The same row with `owner` before its label, so that the rows of several documents in 1 description say which
    /// document each belongs to.
    pub(crate) fn prefixed(&self, owner: &Text) -> Self {
        Self::new(
            Text::join([owner.clone(), Text::fixed(" "), self.label.clone()]),
            self.value.clone(),
        )
    }

    #[must_use]
    pub fn label(&self) -> &str {
        self.label.as_str()
    }

    #[must_use]
    pub fn value(&self) -> &str {
        self.value.as_str()
    }
}

/// What a decoder says about 1 request. Every text in it is non-empty printable ASCII, and none of it can change after
/// it is made, because its fields are private and [`Description::new`] is the only way to make one. Its texts are
/// [`Text`], so document text reaches it only through [`crate::escape`], and its headlines are [`Line`], so document text
/// reaches them only as a name that passed its grammar.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Description {
    reason: Text,
    kind: Text,
    headlines: Vec<Line>,
    change: Option<Text>,
    details: Vec<Detail>,
}

impl Description {
    /// Checks every text of a description and builds it. The texts are:
    ///
    /// - `reason`, the phrase after "Tilism Access is trying to" in the OS prompt, such as "give agent-m root on s2
    ///   for 10 min": a lowercase verb phrase of at most [`REASON_LIMIT`] characters, with no final period.
    /// - `kind`, the short label above the headline that names the kind of request, such as "Root request".
    /// - `headlines`, signer.md's headlines ("Approval headlines") in their order, each 1 line of printable ASCII with
    ///   no line separator, and at least 1. Each is a [`Line`], so it holds only checked names and values of a fixed
    ///   type, never free text.
    /// - `change`, the open values: each value of signer.md's list under "Approval headlines" that the approval holds
    ///   and that the owner compares, as sentences in the order of that list, or `None` when it holds none. A
    ///   describer that signer.md's fixed forms cover holds only these, and the others keep their change sentence
    ///   here until their headlines follow the section.
    /// - `details`, the raw fields in the order the details view lists them, which hold everything else.
    ///
    /// Only the reason has a length cap here, because only the reason has one in the spec. `kind`, the headlines,
    /// `change` and the details are not clipped: each describer bounds the text it puts in them by the caps of its own
    /// document.
    ///
    /// # Errors
    ///
    /// Returns [`Refusal::Description`] for the first text that is empty or not printable ASCII, for no headline at all,
    /// and for a reason that does not start with a lowercase letter, ends with a period or is longer than
    /// [`REASON_LIMIT`]. A describer that is refused here has a bug, and the request is refused rather than shown with
    /// the text corrected.
    pub fn new(
        reason: Text,
        kind: Text,
        headlines: Vec<Line>,
        change: Option<Text>,
        details: Vec<Detail>,
    ) -> Result<Self, Refusal> {
        check(Field::Reason, &reason)?;
        check_reason(reason.as_str())?;
        check(Field::Kind, &kind)?;
        if headlines.is_empty() {
            return Err(refuse(Field::Headline, TextFault::Empty));
        }
        for headline in &headlines {
            check_str(Field::Headline, headline.as_str())?;
        }
        if let Some(change) = &change {
            check(Field::Change, change)?;
        }
        for detail in &details {
            check(Field::DetailLabel, &detail.label)?;
            check(Field::DetailValue, &detail.value)?;
        }
        Ok(Self {
            reason,
            kind,
            headlines,
            change,
            details,
        })
    }

    /// The phrase after "Tilism Access is trying to".
    #[must_use]
    pub fn reason(&self) -> &str {
        self.reason.as_str()
    }

    /// The short label above the headline.
    #[must_use]
    pub fn kind(&self) -> &str {
        self.kind.as_str()
    }

    /// The headlines, in the order shown.
    #[must_use]
    pub fn headlines(&self) -> Vec<&str> {
        self.headlines.iter().map(Line::as_str).collect()
    }

    /// The open values, when the approval holds any.
    #[must_use]
    pub fn change(&self) -> Option<&str> {
        self.change.as_ref().map(Text::as_str)
    }

    /// The open values as [`Text`], for a describer that puts them into a larger description.
    pub(crate) fn change_text(&self) -> Option<&Text> {
        self.change.as_ref()
    }

    /// The raw fields, in the order the details view lists them.
    #[must_use]
    pub fn details(&self) -> &[Detail] {
        &self.details
    }
}

fn refuse(field: Field, fault: TextFault) -> Refusal {
    Refusal::Description { field, fault }
}

/// The printable-ASCII rule is held by the type for escaped text, and this check is what holds a describer's own phrase
/// to it.
fn check(field: Field, text: &Text) -> Result<(), Refusal> {
    check_str(field, text.as_str())
}

fn check_str(field: Field, text: &str) -> Result<(), Refusal> {
    if text.is_empty() {
        return Err(refuse(field, TextFault::Empty));
    }
    if !is_printable_ascii(text) {
        return Err(refuse(field, TextFault::NotPrintableAscii));
    }
    Ok(())
}

/// The reason continues "Tilism Access is trying to", so it needs the rules of a phrase on top of those of any text.
/// The text is printable ASCII by now, so its bytes are its characters.
fn check_reason(reason: &str) -> Result<(), Refusal> {
    if !reason
        .bytes()
        .next()
        .is_some_and(|first| first.is_ascii_lowercase())
    {
        return Err(refuse(Field::Reason, TextFault::NotLowercaseStart));
    }
    if reason.ends_with('.') {
        return Err(refuse(Field::Reason, TextFault::EndsWithPeriod));
    }
    if reason.len() > REASON_LIMIT {
        return Err(refuse(
            Field::Reason,
            TextFault::TooLong {
                characters: reason.len(),
            },
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::escape;

    fn build(
        reason: &'static str,
        kind: &'static str,
        headline: &'static str,
        change: Option<&'static str>,
        detail: (&'static str, &'static str),
    ) -> Result<Description, Refusal> {
        Description::new(
            Text::fixed(reason),
            Text::fixed(kind),
            vec![Line::fixed(headline)],
            change.map(Text::fixed),
            vec![Detail::new(Text::fixed(detail.0), Text::fixed(detail.1))],
        )
    }

    #[test]
    fn description_refuses_text_that_breaks_the_rules_and_accepts_one_that_keeps_them() {
        let long = "a".repeat(REASON_LIMIT + 1);
        let ok = ("check a key", "Key check", "A test.", None, ("k", "v"));
        assert!(build(ok.0, ok.1, ok.2, ok.3, ok.4).is_ok());
        let at_limit = Description::new(
            escape(&"a".repeat(REASON_LIMIT)),
            Text::fixed(ok.1),
            vec![Line::fixed(ok.2)],
            None,
            Vec::new(),
        );
        assert!(at_limit.is_ok());

        let too_long = Description::new(
            escape(&long),
            Text::fixed(ok.1),
            vec![Line::fixed(ok.2)],
            None,
            Vec::new(),
        );
        let cases = [
            (
                build("", ok.1, ok.2, ok.3, ok.4),
                Field::Reason,
                TextFault::Empty,
            ),
            (
                build("Check a key", ok.1, ok.2, ok.3, ok.4),
                Field::Reason,
                TextFault::NotLowercaseStart,
            ),
            (
                build("3 keys", ok.1, ok.2, ok.3, ok.4),
                Field::Reason,
                TextFault::NotLowercaseStart,
            ),
            (
                build("check a key.", ok.1, ok.2, ok.3, ok.4),
                Field::Reason,
                TextFault::EndsWithPeriod,
            ),
            (
                too_long,
                Field::Reason,
                TextFault::TooLong {
                    characters: REASON_LIMIT + 1,
                },
            ),
            (
                build("check a key\n", ok.1, ok.2, ok.3, ok.4),
                Field::Reason,
                TextFault::NotPrintableAscii,
            ),
            (
                build(ok.0, "", ok.2, ok.3, ok.4),
                Field::Kind,
                TextFault::Empty,
            ),
            (
                build(ok.0, ok.1, "caf\u{e9}", ok.3, ok.4),
                Field::Headline,
                TextFault::NotPrintableAscii,
            ),
            (
                build(ok.0, "k\u{7f}", ok.2, ok.3, ok.4),
                Field::Kind,
                TextFault::NotPrintableAscii,
            ),
            (
                Description::new(
                    Text::fixed(ok.0),
                    Text::fixed(ok.1),
                    Vec::new(),
                    None,
                    Vec::new(),
                ),
                Field::Headline,
                TextFault::Empty,
            ),
            (
                build(ok.0, ok.1, ok.2, Some(""), ok.4),
                Field::Change,
                TextFault::Empty,
            ),
            (
                build(ok.0, ok.1, ok.2, ok.3, ("", "v")),
                Field::DetailLabel,
                TextFault::Empty,
            ),
            (
                build(ok.0, ok.1, ok.2, ok.3, ("k", "a\u{202E}b")),
                Field::DetailValue,
                TextFault::NotPrintableAscii,
            ),
        ];
        for (got, field, fault) in cases {
            assert_eq!(got, Err(Refusal::Description { field, fault }));
        }
    }
}
