//! The client strings of `pkg/texts/strings.json`, which the decoder fills as the Go client fills them, so that the CLI
//! and the apps show 1 text. The file is the templates' 1 home: the decoder reads each template that it fills from it
//! when it is compiled, and a template that the file lacks is a compile error.
//!
//! A slot is `{name}`. [`fill`] replaces each slot in 1 left-to-right scan and never scans the text of a value again, so a
//! value that holds `{tenant}` or `}` reads as itself. Each value is text that the caller escaped, and a list is joined as
//! a sentence's list (`a`, `a and b`, `a, b and c`), which `testvectors/strings/escapes.json` holds.

use crate::text::Text;

/// The file, which is canonical JSON of `strings`, each an `id` and a `text`.
const STRINGS: &str = include_str!("../../../../pkg/texts/strings.json");

/// "It adds agent {agent}, key {key}, to role {role} on {targets}.", the sentence that names an agent that a policy
/// adds with 1 role, and its key, for the owner to pair (signer.md, "An agent's key").
pub(crate) const AGENT_ADDS: &str = template("agent-adds");

/// "The owner can log in as {account}.", a line of who can log in to a server.
pub(crate) const LOGINS_OWNER: &str = template("logins-owner");

/// "Agent {agent} can log in as {account}.", a line of who can log in to a server.
pub(crate) const LOGINS_AGENT: &str = template("logins-agent");

/// "Delegate {delegation} can log in as {account} until {expires}.", a line of who can log in to a server.
pub(crate) const LOGINS_DELEGATE: &str = template("logins-delegate");

/// "This device cannot show yet who can log in to {host}.", the answer for a server with no base that `follow` verified.
pub(crate) const LOGINS_NONE_HELD: &str = template("logins-none-held");

/// Whether `bytes` holds `part` at `at`.
const fn holds_at(bytes: &[u8], at: usize, part: &[u8]) -> bool {
    if at + part.len() > bytes.len() {
        return false;
    }
    let mut index = 0;
    while index < part.len() {
        if bytes[at + index] != part[index] {
            return false;
        }
        index += 1;
    }
    true
}

/// The text of the template `id` in [`STRINGS`]. The file is canonical JSON, so an entry is spelled `"id":"<id>","text":"`
/// and its text runs to the next `"`, and a template that holds a JSON escape, which nothing of the file's text needs, is
/// refused rather than read wrongly.
///
/// # Panics
///
/// When `id` names no template of the file or its text holds an escape. Every caller is a constant, so that is a compile
/// error and never a refusal of a request.
const fn template(id: &str) -> &'static str {
    const ID: &[u8] = b"\"id\":\"";
    const TEXT: &[u8] = b"\",\"text\":\"";
    let json = STRINGS.as_bytes();
    let id = id.as_bytes();
    let mut at = 0;
    while at < json.len() {
        if holds_at(json, at, ID)
            && holds_at(json, at + ID.len(), id)
            && holds_at(json, at + ID.len() + id.len(), TEXT)
        {
            let start = at + ID.len() + id.len() + TEXT.len();
            let mut end = start;
            while end < json.len() && json[end] != b'"' {
                assert!(
                    json[end] != b'\\',
                    "a template of pkg/texts/strings.json holds a JSON escape"
                );
                end += 1;
            }
            let (_, rest) = json.split_at(start);
            let (text, _) = rest.split_at(end - start);
            match core::str::from_utf8(text) {
                Ok(text) => return text,
                Err(_) => panic!("a template of pkg/texts/strings.json is not UTF-8"),
            }
        }
        at += 1;
    }
    panic!("pkg/texts/strings.json has no template of this id")
}

/// `template` with each slot `{name}` replaced by the text that `slots` gives for `name`, in 1 scan from the left. A slot
/// that `slots` does not give is written as it stands, and the tests of each template fill all of its slots.
pub(crate) fn fill(template: &'static str, slots: &[(&str, Text)]) -> Text {
    let mut parts = Vec::new();
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        let (before, slot) = rest.split_at(open);
        parts.push(Text::fixed(before));
        let Some(close) = slot.find('}') else {
            rest = slot;
            break;
        };
        let (whole, after) = slot.split_at(close + 1);
        let name = &whole[1..close];
        parts.push(
            slots
                .iter()
                .find(|(slot, _)| *slot == name)
                .map_or_else(|| Text::fixed(whole), |(_, text)| text.clone()),
        );
        rest = after;
    }
    parts.push(Text::fixed(rest));
    Text::join(parts)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::canonical::{Field, Limits, Schema, read};
    use crate::show::sentence_list;
    use crate::text::escape;

    const STR: Schema = Schema::Str;
    const CASE: [Field; 5] = [
        Field::optional("id", STR),
        Field::optional("input", STR),
        Field::optional("lists", Schema::map(&Schema::list(&STR))),
        Field::optional("values", Schema::map(&STR)),
        Field::required("want", STR),
    ];
    static ESCAPES: [Field; 1] = [Field::required(
        "escapes",
        Schema::list(&Schema::Object(&CASE)),
    )];
    const LIMITS: Limits = Limits {
        max_bytes: 1 << 20,
        max_depth: 6,
        max_key: 64,
        max_string: 4 << 10,
        max_entries: 1024,
        max_values: 1 << 16,
        max_held: 4 << 20,
    };

    /// The text that the hex of a case spells, which every case of the file keeps to UTF-8.
    fn unhex(hex: &str) -> String {
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("hex"))
            .collect();
        String::from_utf8(bytes).expect("UTF-8")
    }

    #[test]
    fn every_escape_and_fill_of_the_shared_vectors_gives_its_text() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testvectors/strings/escapes.json");
        let bytes = std::fs::read(&path).expect("the shared escape vectors");
        let file = read(&bytes, &LIMITS, &ESCAPES).expect("canonical JSON of escapes");
        let mut lists = 0;
        for case in file.list("escapes").unwrap() {
            let case = case.as_object().unwrap();
            let want = case.string("want").unwrap();
            let id = case.string("id").unwrap();
            if id.is_empty() {
                let input = unhex(case.string("input").unwrap());
                assert_eq!(escape(&input).as_str(), want, "the escape of {input:?}");
                continue;
            }
            let mut slots: Vec<(&str, Text)> = case
                .map("values")
                .unwrap()
                .iter()
                .map(|(name, value)| (name.as_str(), escape(&unhex(value.as_str().unwrap()))))
                .collect();
            for (name, items) in case.map("lists").unwrap() {
                let items = items.as_list().unwrap();
                slots.push((
                    name.as_str(),
                    sentence_list(
                        items
                            .iter()
                            .map(|item| escape(&unhex(item.as_str().unwrap())))
                            .collect(),
                    ),
                ));
                lists += 1;
            }
            assert_eq!(fill(template(id), &slots).as_str(), want, "{id}");
        }
        assert_eq!(lists, 4, "the list joins of the shared vectors");
    }
}
