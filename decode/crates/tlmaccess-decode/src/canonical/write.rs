//! The writer of the 1 spelling of a string that canonical-form.md, "Strings", accepts.
//!
//! A decoder that builds the bytes of a document, to compare them with the bytes it was shown, writes each string with
//! this, so that the reader's rule and the writer's are in 1 place.

/// Appends `text` to `out` as a JSON string between double quotes, with the escapes that canonical-form.md lists and no
/// others: every other character, U+007F, U+2028 and the characters above U+FFFF included, is written as itself.
pub(crate) fn push_string(out: &mut String, text: &str) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            control if control < ' ' => {
                let code = u32::from(control);
                out.push_str("\\u00");
                out.extend(char::from_digit(code >> 4, 16));
                out.extend(char::from_digit(code & 0xf, 16));
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::super::{Field, Limits, Schema, read};
    use super::*;

    static FIELDS: [Field; 1] = [Field::required("s", Schema::Str)];
    const LIMITS: Limits = Limits {
        max_bytes: 64,
        max_depth: 1,
        max_key: 4,
        max_string: 32,
        max_entries: 1,
        max_values: 2,
        max_held: 1 << 10,
    };

    #[test]
    fn a_string_is_written_in_the_spelling_that_the_reader_accepts() {
        let rows = [
            ("plain", "plain", r#""plain""#),
            ("a quote and a backslash", "a\"\\", r#""a\"\\""#),
            ("the short escapes", "\u{8}\t\n\u{c}\r", r#""\b\t\n\f\r""#),
            (
                "another control character",
                "\u{1}\u{1f}",
                r#""\u0001\u001f""#,
            ),
            ("a solidus and DEL", "/\u{7f}", "\"/\u{7f}\""),
            (
                "characters that need no escape",
                "\u{2028}é😀",
                "\"\u{2028}é😀\"",
            ),
        ];
        for (name, text, want) in rows {
            let mut written = String::new();
            push_string(&mut written, text);
            assert_eq!(written, want, "{name}");
            let document = format!(r#"{{"s":{written}}}"#);
            let object = read(document.as_bytes(), &LIMITS, &FIELDS)
                .unwrap_or_else(|error| panic!("{name}: the reader refuses it: {error}"));
            assert_eq!(object.string("s").ok(), Some(text), "{name}: read back");
        }
    }
}
