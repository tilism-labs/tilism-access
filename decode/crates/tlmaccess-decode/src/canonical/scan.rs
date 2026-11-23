//! The spellings: strings with their escapes, decimal strings, and the order of keys. Each function reads bytes and holds
//! no state, so the rules of "Strings" and "Numbers" in canonical-form.md live in 1 place.

use std::borrow::Cow;
use std::cmp::Ordering;

use super::error::{Error, Reason};

/// The digits of 2^53 - 1, which is the most that a number may have. The reader looks at 1 more, and a 17th digit puts
/// the number past 2^53 - 1, so a run of a million digits costs 17 bytes of reading.
pub(super) const MAX_DIGITS: usize = 16;

/// The largest integer that every RFC 8785 implementation writes back digit for digit, 2^53 - 1.
pub(super) const MAX_SAFE_INT: u64 = (1 << 53) - 1;

/// Orders 2 strings by their UTF-16 code units, which is how RFC 8785 sorts keys. A code point above U+FFFF is 2 units
/// and sorts by its high surrogate, so it sorts before U+E000 to U+FFFF, and a sort by code point or by UTF-8 byte
/// would get that case wrong.
pub(super) fn compare_utf16(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Reads the string whose opening quote is at `start` and returns it unescaped, with the offset after its closing
/// quote. The string is at most `limit` bytes as written, escapes included, and the cap is checked at every step.
///
/// Only the escapes of the table in "Strings" are read: `\"`, `\\`, `\b`, `\t`, `\n`, `\f`, `\r` and `\u00` with 2
/// lower-case hexadecimal digits for any other character below U+0020. A raw control character, a byte sequence that
/// is not UTF-8 (a surrogate written in UTF-8 included) and any other escape are `NotCanonical`.
///
/// A string without escapes is borrowed from `data`, and 1 with escapes is built in a new `String`.
pub(super) fn string(
    data: &[u8],
    start: usize,
    limit: usize,
) -> Result<(Cow<'_, str>, usize), Error> {
    let body = start + 1;
    let mut at = body;
    let mut run = body;
    let mut owned: Option<String> = None;
    while let Some(&c) = data.get(at) {
        if at - body > limit {
            return Err(Error::new(
                Reason::Limit,
                start,
                "a string or key longer than its cap",
            ));
        }
        match c {
            b'"' => {
                let tail = utf8(data, run, at)?;
                let text = match owned {
                    Some(mut text) => {
                        text.push_str(tail);
                        Cow::Owned(text)
                    }
                    None => Cow::Borrowed(tail),
                };
                return Ok((text, at + 1));
            }
            b'\\' => {
                let text = owned.get_or_insert_with(String::new);
                text.push_str(utf8(data, run, at)?);
                let rest = data.get(at..).unwrap_or_default();
                let (escaped, size) = unescape(rest).ok_or(Error::new(
                    Reason::NotCanonical,
                    at,
                    "an escape that RFC 8785 does not write",
                ))?;
                text.push(escaped);
                at += size;
                run = at;
            }
            0..=0x1f => {
                return Err(Error::new(
                    Reason::NotCanonical,
                    at,
                    "a raw control character in a string",
                ));
            }
            _ => at += 1,
        }
    }
    Err(Error::new(
        Reason::NotCanonical,
        data.len(),
        "a string that is not closed",
    ))
}

/// The text of `data[from..to]`, a run of a string with no escape in it. This is the 1 place that checks UTF-8, and it
/// refuses what `from_utf8` refuses: a byte that starts no sequence, a sequence that is cut off or has a bad
/// continuation byte, an overlong form, a surrogate written in UTF-8, and a value past U+10FFFF.
fn utf8(data: &[u8], from: usize, to: usize) -> Result<&str, Error> {
    data.get(from..to)
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .ok_or(Error::new(
            Reason::NotCanonical,
            from,
            "text that is not valid UTF-8",
        ))
}

/// The character that the escape at the start of `s` stands for and the length of the escape, or `None` for an escape
/// that a writer does not produce.
fn unescape(s: &[u8]) -> Option<(char, usize)> {
    let short = match *s.get(1)? {
        b'"' => '"',
        b'\\' => '\\',
        b'b' => '\u{8}',
        b't' => '\t',
        b'n' => '\n',
        b'f' => '\u{c}',
        b'r' => '\r',
        b'u' => return unescape_control(s),
        _ => return None,
    };
    Some((short, 2))
}

/// `\u00` and 2 lower-case hexadecimal digits, for a character below U+0020 that has no short form.
fn unescape_control(s: &[u8]) -> Option<(char, usize)> {
    let &[b'\\', b'u', b'0', b'0', hi, lo] = s.get(..6)? else {
        return None;
    };
    let code = (hex_digit(hi)? << 4) | hex_digit(lo)?;
    let has_short_form = matches!(code, 0x08 | 0x09 | 0x0a | 0x0c | 0x0d);
    if code >= 0x20 || has_short_form {
        return None;
    }
    Some((char::from(code), 6))
}

/// The value of a lower-case hexadecimal digit, and `None` for any other byte, upper case included.
pub(crate) const fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// The value of a decimal string: digits only, no sign, no leading zero except for `"0"` itself, and at most 2^64 - 1.
pub(super) fn decimal(text: &str) -> Option<u64> {
    let digits = text.as_bytes();
    if digits.first() == Some(&b'0') && digits.len() > 1 {
        return None;
    }
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0u64, |value, &digit| {
        if !digit.is_ascii_digit() {
            return None;
        }
        value.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
    })
}
