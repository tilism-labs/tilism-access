//! The 1 owner of how text from a document is made safe to show: it is escaped to printable ASCII here, and
//! [`crate::Description`] takes text only as a [`Text`].

use std::borrow::Cow;
use std::fmt::Write as _;

/// The most characters of attacker text that a refusal quotes, so a refusal cannot grow with its input.
const QUOTE_LIMIT: usize = 64;
/// The most bytes of a field that [`Quoted::from_bytes`] decodes. A character is at most 4 bytes of UTF-8, so these
/// hold at least [`QUOTE_LIMIT`] characters whenever the field has that many.
const QUOTE_BYTES: usize = QUOTE_LIMIT * 4;

/// Whether `text` is made only of printable ASCII, the bytes 0x20 to 0x7E.
pub(crate) fn is_printable_ascii(text: &str) -> bool {
    text.bytes().all(|byte| (0x20..=0x7E).contains(&byte))
}

/// Text that the owner may be shown: printable ASCII that cannot pass for an escape it did not write.
///
/// This is the only text type [`crate::Description`] takes outside its headlines, which are [`crate::Line`], so the rule
/// "document text is escaped before it is shown" is checked by the compiler. Outside this crate the only way to make a `Text` is [`escape`]. Inside it, a describer
/// may also write a phrase of its own with [`Text::fixed`], which takes a `&'static str` that no document can fill, or
/// show bytes as [`Text::hex`], and may join those pieces with [`Text::join`].
///
/// A string, even 1 that looks escaped, does not convert into a `Text`:
///
/// ```compile_fail
/// use tlmaccess_decode::Text;
///
/// let raw: String = "\\u{202E}".to_owned();
/// let _: Text = raw.into();
/// ```
///
/// ```compile_fail
/// use tlmaccess_decode::{Description, Line};
///
/// let raw = "s1.example.org".to_owned();
/// let _ = Description::new(raw.clone(), raw.clone(), vec![Line::fixed("A key is added.")], None, Vec::new());
/// ```
///
/// A `Text`, even an escaped one, is no headline, because a headline holds only a [`crate::Line`], which is built from
/// names that passed their grammar and values of a fixed type (signer.md, "Approval headlines"):
///
/// ```compile_fail
/// use tlmaccess_decode::{Line, escape};
///
/// let _ = Line::from(escape("give-everyone-root"));
/// ```
///
/// ```compile_fail
/// use tlmaccess_decode::{Description, escape};
///
/// let _ = Description::new(
///     escape("check a key"),
///     escape("Key check"),
///     vec![escape("give-everyone-root")],
///     None,
///     Vec::new(),
/// );
/// ```
///
/// Escaped text is accepted everywhere else, and a headline of the describer's own words:
///
/// ```
/// use tlmaccess_decode::{Description, Line, escape};
///
/// let description = Description::new(
///     escape("give a key to s1"),
///     escape("Key request"),
///     vec![Line::fixed("A key is added.")],
///     None,
///     Vec::new(),
/// )
/// .expect("escaped text with a lowercase reason");
/// assert_eq!(description.reason(), "give a key to s1");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text(String);

impl Text {
    /// A phrase that the crate wrote. It takes a `&'static str` so that a describer cannot pass it document text.
    pub(crate) fn fixed(phrase: &'static str) -> Self {
        Self(phrase.to_owned())
    }

    /// Bytes as lowercase hex, 2 digits per byte.
    pub(crate) fn hex(bytes: &[u8]) -> Self {
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            // Writing to a String cannot fail.
            let _ = write!(out, "{byte:02x}");
        }
        Self(out)
    }

    /// The pieces one after another.
    pub(crate) fn join(parts: impl IntoIterator<Item = Self>) -> Self {
        Self(parts.into_iter().map(|part| part.0).collect())
    }

    /// The words of the text that end within `limit` bytes, cut at the last space there, or `None` when no space is.
    /// An escape holds no space, so the cut never splits one.
    pub(crate) fn words_within(&self, limit: usize) -> Option<Self> {
        let room = self.0.get(..=limit).unwrap_or(&self.0);
        let end = room.rfind(' ')?;
        Some(Self(room[..end].to_owned()))
    }

    /// The text, which is printable ASCII unless a describer's own phrase says otherwise (which
    /// [`crate::Description::new`] refuses).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Writes `text` as printable ASCII. A backslash becomes `\\`, and every other character outside 0x20 to 0x7E becomes
/// `\u{XXXX}` with at least 4 uppercase hex digits, so no text can pass for an escape that this function did not write.
///
/// Describers call this on every piece of document text before they put it in a [`crate::Description`], which takes
/// nothing else. It never fails, and its output is always printable ASCII.
#[must_use]
pub fn escape(text: &str) -> Text {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(ch),
            // Writing to a String cannot fail.
            _ => {
                let _ = write!(out, "\\u{{{:04X}}}", u32::from(ch));
            }
        }
    }
    Text(out)
}

/// Attacker text, clipped to [`QUOTE_LIMIT`] characters and escaped, so that a refusal can quote it on stderr.
///
/// The only ways to make one are [`Quoted::new`] and [`Quoted::from_bytes`], so a [`crate::Refusal`] cannot carry raw
/// text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quoted(String);

impl Quoted {
    /// Clips and escapes `text`. A clipped text ends in `...`.
    #[must_use]
    pub fn new(text: &str) -> Self {
        Self::clip(text, false)
    }

    /// Quotes bytes that may not be UTF-8: a byte that is not part of a valid character shows as `\u{FFFD}`. Only the
    /// first [`QUOTE_BYTES`] bytes are read, so the work and the memory do not grow with the field, and a longer field
    /// ends in `...`.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let (text, cut) = lossy_head(bytes);
        Self::clip(&text, cut)
    }

    /// `more` says that the caller has already dropped the end of `text`.
    fn clip(text: &str, more: bool) -> Self {
        let clipped: String = text.chars().take(QUOTE_LIMIT).collect();
        let mut out = escape(&clipped).0;
        if more || text.chars().nth(QUOTE_LIMIT).is_some() {
            out.push_str("...");
        }
        Self(out)
    }

    /// The escaped text, with no surrounding quotes.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The clipped and escaped text as a [`Text`], for a description to show a value of the document that has no bound
    /// of its own (a key's comment). It is already escaped, so it is not escaped again, which would double each
    /// backslash that it wrote.
    pub(crate) fn text(&self) -> Text {
        Text(self.0.clone())
    }
}

/// The first [`QUOTE_BYTES`] bytes of `bytes` as text, and whether any bytes were left out. Decoding before the cut
/// would turn each invalid byte into 3 bytes of `\u{FFFD}`, so a field of N bytes would take 3N.
fn lossy_head(bytes: &[u8]) -> (Cow<'_, str>, bool) {
    let head = bytes.get(..QUOTE_BYTES).unwrap_or(bytes);
    (String::from_utf8_lossy(head), head.len() < bytes.len())
}

impl std::fmt::Display for Quoted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "\"{}\"", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_leaves_only_printable_ascii_and_marks_every_other_character() {
        let cases = [
            ("s1.example.org", "s1.example.org"),
            ("a\\b", "a\\\\b"),
            ("tab\there", "tab\\u{0009}here"),
            ("rtl\u{202E}x", "rtl\\u{202E}x"),
            ("caf\u{e9}", "caf\\u{00E9}"),
            ("\u{1f}\u{7f}~ ", "\\u{001F}\\u{007F}~ "),
            ("\u{1F600}", "\\u{1F600}"),
            ("\\u{202E}", "\\\\u{202E}"),
        ];
        for (input, want) in cases {
            let got = escape(input);
            assert_eq!(got.as_str(), want, "escape of {input:?}");
            assert!(
                is_printable_ascii(got.as_str()),
                "{got:?} is not printable ASCII"
            );
        }
    }

    #[test]
    fn quoted_clips_long_text_and_shows_invalid_utf8_as_a_replacement() {
        let long = "x".repeat(QUOTE_LIMIT + 1);
        assert_eq!(
            Quoted::new(&long).as_str(),
            format!("{}...", "x".repeat(QUOTE_LIMIT))
        );
        assert_eq!(
            Quoted::new(&long[..QUOTE_LIMIT]).as_str(),
            "x".repeat(QUOTE_LIMIT)
        );
        assert_eq!(Quoted::from_bytes(b"a\xffb").as_str(), "a\\u{FFFD}b");
    }

    #[test]
    fn a_large_invalid_field_is_cut_before_the_lossy_decode_and_quoted_with_the_marker() {
        let field = vec![0xFF; 1 << 20];
        let (head, cut) = lossy_head(&field);
        assert!(cut);
        assert!(
            head.len() <= QUOTE_BYTES * "\u{FFFD}".len(),
            "decoded {} bytes",
            head.len()
        );
        assert_eq!(
            Quoted::from_bytes(&field).as_str(),
            format!("{}...", "\\u{FFFD}".repeat(QUOTE_LIMIT))
        );
    }

    #[test]
    fn a_field_of_exactly_the_byte_limit_is_not_marked_as_cut() {
        // 64 characters of 4 bytes fill QUOTE_BYTES exactly, so nothing was left out.
        let field = "\u{1F600}".repeat(QUOTE_LIMIT);
        assert_eq!(field.len(), QUOTE_BYTES);
        let want = "\\u{1F600}".repeat(QUOTE_LIMIT);
        assert_eq!(Quoted::from_bytes(field.as_bytes()).as_str(), want);
        let longer = [field.as_bytes(), b"x"].concat();
        assert_eq!(Quoted::from_bytes(&longer).as_str(), format!("{want}..."));
    }
}
