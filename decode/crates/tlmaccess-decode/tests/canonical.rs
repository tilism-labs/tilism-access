//! The rules of canonical-form.md through the public entry point, `canonical::read`. Each row of a table is the bytes
//! of a whole document, and a refusal row names the reason the reader must give.
// A table is 1 list of documents, which rustfmt spreads over several lines for each row.
#![allow(clippy::too_many_lines)]

mod common;

use std::mem::size_of;

use Reason::{
    DuplicateKey, FieldType, Limit, MissingField, NotCanonical, SchemaMisuse, UnknownField,
};
use common::charged;
use tlmaccess_decode::canonical::{Field, Limits, Reason, Schema, Value, check_schema, read};

const STR: Schema = Schema::Str;
const UINT: Schema = Schema::Uint;
const SCALARS: [Field; 2] = [Field::required("s", STR), Field::optional("n", UINT)];
const HOLDS_LIST: [Field; 1] = [Field::optional("xs", Schema::list(&STR))];
/// A type whose only field is a required object, which `Object::object` reads.
static HOLDS_OBJECT: [Field; 1] = [Field::required("o", Schema::Object(&SCALARS))];
const ROW: Schema = Schema::list_at_most(&STR, 2);

/// A document type with a field of every kind, named a to m so that the keys of a document sort in the order the
/// fields are written here.
static FIELDS: [Field; 15] = [
    Field::required("a", STR),
    Field::required("b", Schema::list(&STR)),
    Field::required("c", Schema::map(&UINT)),
    Field::optional("d", Schema::Bool),
    Field::optional("e", UINT),
    Field::optional("f", Schema::Int),
    Field::optional("g", Schema::Decimal),
    Field::optional("h", STR),
    Field::optional("i", Schema::list_at_most(&STR, 2)),
    Field::optional("j", Schema::map_at_most(&UINT, 2)),
    Field::optional("k", Schema::list_at_most(&ROW, 3)),
    Field::optional("l", Schema::Object(&SCALARS)),
    Field::optional("m", Schema::Object(&HOLDS_LIST)),
    // Numbers in arrays, where a value of 0 is not the empty value of an optional field.
    Field::optional("n", Schema::list(&Schema::Int)),
    Field::optional("o", Schema::list(&Schema::Decimal)),
];

const BASE: Limits = Limits {
    max_bytes: 1 << 20,
    max_depth: 8,
    max_key: 64,
    max_string: 1 << 10,
    max_entries: 100,
    max_values: 1000,
    max_held: 1 << 20,
};

/// The smallest document: the 3 required fields, written empty where they can be. It holds 4 values.
const MINIMAL: &[u8] = br#"{"a":"x","b":[],"c":{}}"#;

/// The smallest document with `extra`, which is members after `c`, written as it is.
fn with(extra: &str) -> Vec<u8> {
    format!(r#"{{"a":"x","b":[],"c":{{}},{extra}}}"#).into_bytes()
}

/// A document whose `b` array holds `items`, written as they are.
fn with_b(items: &str) -> Vec<u8> {
    format!(r#"{{"a":"x","b":[{items}],"c":{{}}}}"#).into_bytes()
}

/// The 6 bytes of an escape `\u` and 4 hexadecimal digits. It is built from parts, so that no source line holds one.
fn esc(hex: &str) -> Vec<u8> {
    format!("{}u{hex}", '\\').into_bytes()
}

struct Case {
    name: &'static str,
    doc: Vec<u8>,
    limits: Limits,
    reason: Option<Reason>,
}

/// A document that the reader must refuse with `reason`, under the base caps.
fn refuse(name: &'static str, doc: impl Into<Vec<u8>>, reason: Reason) -> Case {
    Case {
        name,
        doc: doc.into(),
        limits: BASE,
        reason: Some(reason),
    }
}

/// A document that the reader must accept, under the base caps.
fn accept(name: &'static str, doc: impl Into<Vec<u8>>) -> Case {
    Case {
        name,
        doc: doc.into(),
        limits: BASE,
        reason: None,
    }
}

impl Case {
    fn under(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }
}

fn run(cases: Vec<Case>) {
    for case in cases {
        let got = read(&case.doc, &case.limits, &FIELDS);
        match (case.reason, got) {
            (None, Ok(_)) => {}
            (None, Err(err)) => panic!("{}: refused: {err}", case.name),
            (Some(want), Ok(_)) => panic!("{}: accepted, want {want:?}", case.name),
            (Some(want), Err(err)) => assert_eq!(err.reason(), want, "{}: {err}", case.name),
        }
    }
}

#[test]
fn documents_in_the_one_canonical_spelling_are_read() {
    let raw = "{\"a\":\"\u{7f}\u{2028}\u{1F600}\",\"b\":[],\"c\":{}}";
    // U+10000 is the surrogate pair D800 DC00 and U+FFFD is a single unit, so the pair sorts first.
    let utf16_order = "{\"a\":\"x\",\"b\":[],\"c\":{\"\u{10000}\":1,\"\u{fffd}\":2}}";
    run(vec![
        accept("minimal", MINIMAL),
        accept(
            "required fields written empty",
            &br#"{"a":"","b":[],"c":{}}"#[..],
        ),
        accept(
            "every optional field",
            with(
                r#""d":true,"e":1,"f":-1,"g":"18446744073709551615","h":"y","i":["p","q"],"j":{"k":1},"k":[["a"],[]],"l":{"s":"z"},"m":{},"n":[0,-5],"o":["0","18446744073709551615"]"#,
            ),
        ),
        accept(
            "integers at 2^53 - 1",
            with(r#""e":9007199254740991,"f":-9007199254740991"#),
        ),
        accept(
            "every escape of the table",
            &br#"{"a":"\"\\\b\t\n\f\r\u0000\u001f/","b":[],"c":{}}"#[..],
        ),
        accept("characters that are written as themselves", raw),
        accept("keys in UTF-16 order, not code point order", utf16_order),
        accept("document at the cap on bytes", MINIMAL).under(Limits {
            max_bytes: MINIMAL.len(),
            ..BASE
        }),
        accept("depth at its cap", with(r#""k":[[]]"#)).under(Limits {
            max_depth: 3,
            ..BASE
        }),
        accept("key at its cap", with(r#""j":{"abc":1}"#)).under(Limits { max_key: 3, ..BASE }),
        accept("escaped key at its cap", with(r#""j":{"\n\n":1}"#))
            .under(Limits { max_key: 4, ..BASE }),
        accept("string at its cap", with(r#""h":"abc""#)).under(Limits {
            max_string: 3,
            ..BASE
        }),
        accept("array at the cap on entries", with_b(r#""x","y""#)).under(Limits {
            max_entries: 2,
            ..BASE
        }),
        accept("document at the cap on values", MINIMAL).under(Limits {
            max_values: 4,
            ..BASE
        }),
        accept(
            "array and map at the caps of their fields",
            with(r#""i":["p","q"],"j":{"p":1,"q":2}"#),
        ),
    ]);
}

#[test]
fn bytes_that_are_not_the_one_spelling_are_refused_as_not_canonical() {
    run(vec![
        refuse("empty input", "", NotCanonical),
        refuse(
            "whitespace before the document",
            &br#" {"a":"x","b":[],"c":{}}"#[..],
            NotCanonical,
        ),
        refuse(
            "whitespace after the document",
            &br#"{"a":"x","b":[],"c":{}} "#[..],
            NotCanonical,
        ),
        refuse(
            "newline after the document",
            &b"{\"a\":\"x\",\"b\":[],\"c\":{}}\n"[..],
            NotCanonical,
        ),
        refuse(
            "a second document after the first",
            &br#"{"a":"x","b":[],"c":{}}{}"#[..],
            NotCanonical,
        ),
        refuse(
            "a word after the document",
            &br#"{"a":"x","b":[],"c":{}}x"#[..],
            NotCanonical,
        ),
        refuse(
            "whitespace after a colon",
            &br#"{"a": "x","b":[],"c":{}}"#[..],
            NotCanonical,
        ),
        refuse(
            "whitespace before a colon",
            &br#"{"a" :"x","b":[],"c":{}}"#[..],
            NotCanonical,
        ),
        refuse(
            "whitespace after a comma",
            &br#"{"a":"x", "b":[],"c":{}}"#[..],
            NotCanonical,
        ),
        refuse(
            "whitespace inside an array",
            &br#"{"a":"x","b":[ ],"c":{}}"#[..],
            NotCanonical,
        ),
        refuse(
            "a trailing comma in an object",
            &br#"{"a":"x","b":[],"c":{},}"#[..],
            NotCanonical,
        ),
        refuse(
            "a trailing comma in an array",
            with_b(r#""x","#),
            NotCanonical,
        ),
        refuse(
            "a leading comma in an array",
            with_b(r#","x""#),
            NotCanonical,
        ),
        refuse(
            "no comma between members",
            &br#"{"a":"x" "b":[],"c":{}}"#[..],
            NotCanonical,
        ),
        refuse(
            "the document ends inside an object",
            &br#"{"a":"x","b":[],"c":{}"#[..],
            NotCanonical,
        ),
        refuse(
            "the document ends inside an array",
            &br#"{"a":"x","b":["#[..],
            NotCanonical,
        ),
        refuse(
            "a string that is not closed",
            &br#"{"a":"x"#[..],
            NotCanonical,
        ),
        refuse("a key without a colon", &br#"{"a""x"}"#[..], NotCanonical),
        refuse(
            "a key that is not a string",
            &br#"{a:"x"}"#[..],
            NotCanonical,
        ),
        refuse(
            "optional keys out of order",
            with(r#""e":1,"d":true"#),
            NotCanonical,
        ),
        refuse(
            "map keys out of order",
            &br#"{"a":"x","b":[],"c":{"b":1,"a":2}}"#[..],
            NotCanonical,
        ),
        refuse(
            "map keys in code point order, which is not UTF-16 order",
            "{\"a\":\"x\",\"b\":[],\"c\":{\"\u{fffd}\":2,\"\u{10000}\":1}}",
            NotCanonical,
        ),
        refuse(
            "a byte that starts no value",
            &br#"{"a":x,"b":[],"c":{}}"#[..],
            NotCanonical,
        ),
        refuse(
            "a plus sign where a value starts",
            with(r#""e":+1"#),
            NotCanonical,
        ),
        refuse(
            "a boolean that is a word starting with t",
            with(r#""d":trux"#),
            NotCanonical,
        ),
        refuse(
            "a boolean that is a word starting with f",
            with(r#""d":falsy"#),
            NotCanonical,
        ),
        refuse(
            "a boolean with letters after it",
            with(r#""d":truex"#),
            NotCanonical,
        ),
    ]);
}

#[test]
fn optional_fields_written_with_their_empty_value_are_refused() {
    run(vec![
        refuse("false", with(r#""d":false"#), NotCanonical),
        refuse("the number 0", with(r#""e":0"#), NotCanonical),
        refuse("the signed number 0", with(r#""f":0"#), NotCanonical),
        refuse("the decimal string 0", with(r#""g":"0""#), NotCanonical),
        refuse("the empty string", with(r#""h":"""#), NotCanonical),
        refuse("an empty array", with(r#""i":[]"#), NotCanonical),
        refuse("an empty map", with(r#""j":{}"#), NotCanonical),
        refuse(
            "an object of scalars that are all empty",
            with(r#""l":{"n":0,"s":""}"#),
            NotCanonical,
        ),
        refuse(
            "an empty array inside an object that has an array",
            with(r#""m":{"xs":[]}"#),
            NotCanonical,
        ),
        accept(
            "an object of scalars with 1 that is not empty",
            with(r#""l":{"n":1,"s":""}"#),
        ),
        accept(
            "an object that has an array, written without it",
            with(r#""m":{}"#),
        ),
    ]);
}

#[test]
fn required_fields_may_not_be_missing_and_unknown_keys_are_refused_before_their_value() {
    run(vec![
        refuse("an empty object", "{}", MissingField),
        refuse(
            "the first required field is missing",
            &br#"{"b":[],"c":{}}"#[..],
            MissingField,
        ),
        refuse(
            "a required field written after a key that sorts later is missing where it belongs",
            &br#"{"b":[],"a":"x","c":{}}"#[..],
            MissingField,
        ),
        refuse(
            "a required field in the middle is missing",
            &br#"{"a":"x","c":{}}"#[..],
            MissingField,
        ),
        refuse(
            "the last required field is missing",
            &br#"{"a":"x","b":[]}"#[..],
            MissingField,
        ),
        refuse(
            "a required field is missing inside an optional object",
            with(r#""l":{"n":1}"#),
            MissingField,
        ),
        refuse(
            "a key in another letter case",
            &br#"{"A":"x","b":[],"c":{}}"#[..],
            UnknownField,
        ),
        refuse(
            "a key that the type does not have",
            with(r#""z":1"#),
            UnknownField,
        ),
        refuse(
            "a key that the type does not have, inside an object",
            with(r#""l":{"q":1,"s":"z"}"#),
            UnknownField,
        ),
        refuse(
            "a key whose value is cut off",
            &br#"{"a":"x","b":[],"c":{},"zz":"#[..],
            UnknownField,
        ),
        refuse(
            "a key twice",
            &br#"{"a":"x","a":"x","b":[],"c":{}}"#[..],
            DuplicateKey,
        ),
        refuse(
            "a key of a map twice",
            &br#"{"a":"x","b":[],"c":{"p":1,"p":2}}"#[..],
            DuplicateKey,
        ),
        refuse(
            "a key twice inside an object",
            with(r#""l":{"s":"z","s":"z"}"#),
            DuplicateKey,
        ),
    ]);
}

#[test]
fn a_value_of_the_wrong_type_is_refused_and_so_is_null() {
    run(vec![
        refuse(
            "null for a required string",
            &br#"{"a":null,"b":[],"c":{}}"#[..],
            FieldType,
        ),
        refuse(
            "null for an optional boolean",
            with(r#""d":null"#),
            FieldType,
        ),
        refuse(
            "null for an optional object",
            with(r#""l":null"#),
            FieldType,
        ),
        refuse("null for an array element", with_b("null"), FieldType),
        refuse(
            "a number for a string",
            &br#"{"a":1,"b":[],"c":{}}"#[..],
            FieldType,
        ),
        refuse("a string for a number", with(r#""e":"1""#), FieldType),
        refuse("a number for a decimal string", with(r#""g":1"#), FieldType),
        refuse(
            "a boolean for a string",
            &br#"{"a":true,"b":[],"c":{}}"#[..],
            FieldType,
        ),
        refuse("a string for a boolean", with(r#""d":"true""#), FieldType),
        refuse(
            "an object for an array",
            &br#"{"a":"x","b":{},"c":{}}"#[..],
            FieldType,
        ),
        refuse(
            "an array for an object",
            &br#"{"a":"x","b":[],"c":[]}"#[..],
            FieldType,
        ),
        refuse(
            "an array for an object with fixed keys",
            with(r#""l":[]"#),
            FieldType,
        ),
        refuse(
            "a string for a value of a map",
            &br#"{"a":"x","b":[],"c":{"p":"q"}}"#[..],
            FieldType,
        ),
        refuse(
            "a negative number for an unsigned field",
            with(r#""e":-1"#),
            FieldType,
        ),
        refuse(
            "a word that starts like null for a string",
            &br#"{"a":nul,"b":[],"c":{}}"#[..],
            FieldType,
        ),
        refuse(
            "a word that starts like true for a string",
            &br#"{"a":tru,"b":[],"c":{}}"#[..],
            FieldType,
        ),
        refuse(
            "a word that starts like null for a boolean",
            with(r#""d":nul"#),
            FieldType,
        ),
        refuse("an array as the document", "[]", FieldType),
        refuse("a string as the document", r#""a""#, FieldType),
    ]);
}

#[test]
fn a_number_in_any_other_spelling_is_refused() {
    run(vec![
        refuse("minus zero", with(r#""n":[-0]"#), NotCanonical),
        refuse("a fraction", with(r#""e":1.0"#), NotCanonical),
        refuse(
            "a fraction after the digits of a signed number",
            with(r#""f":-1.5"#),
            NotCanonical,
        ),
        refuse("an exponent", with(r#""e":1e3"#), NotCanonical),
        refuse("an upper-case exponent", with(r#""e":1E3"#), NotCanonical),
        refuse("a leading zero", with(r#""e":01"#), NotCanonical),
        refuse(
            "a leading zero after a minus sign",
            with(r#""f":-01"#),
            NotCanonical,
        ),
        refuse(
            "a minus sign with no digits",
            with(r#""f":-"#),
            NotCanonical,
        ),
        refuse("17 digits", with(r#""e":10000000000000000"#), NotCanonical),
        refuse(
            "a long run of digits",
            with(&format!(r#""e":{}"#, "9".repeat(5000))),
            NotCanonical,
        ),
        refuse(
            "16 digits past 2^53 - 1",
            with(r#""e":9007199254740992"#),
            NotCanonical,
        ),
        refuse(
            "16 digits past -(2^53 - 1)",
            with(r#""f":-9007199254740992"#),
            NotCanonical,
        ),
        refuse(
            "a decimal string with a leading zero",
            with(r#""o":["01"]"#),
            NotCanonical,
        ),
        refuse(
            "a decimal string with a plus sign",
            with(r#""o":["+1"]"#),
            NotCanonical,
        ),
        refuse(
            "a decimal string with a minus sign",
            with(r#""o":["-1"]"#),
            NotCanonical,
        ),
        refuse("an empty decimal string", with(r#""o":[""]"#), NotCanonical),
        refuse(
            "a decimal string with a fraction",
            with(r#""o":["1.5"]"#),
            NotCanonical,
        ),
        refuse(
            "a decimal string with a letter",
            with(r#""o":["1a"]"#),
            NotCanonical,
        ),
        refuse(
            "a decimal string with a space",
            with(r#""o":[" 1"]"#),
            NotCanonical,
        ),
        refuse(
            "a decimal string past 2^64 - 1",
            with(r#""o":["18446744073709551616"]"#),
            NotCanonical,
        ),
        refuse(
            "a decimal string written with an escape",
            with(&format!(
                r#""o":["{}"]"#,
                String::from_utf8_lossy(&esc("0031"))
            )),
            NotCanonical,
        ),
    ]);
}

#[test]
fn text_that_is_not_the_one_spelling_of_a_string_is_refused() {
    let bytes = |text: &[u8]| {
        [
            br#"{"a":""#.as_slice(),
            text,
            br#"","b":[],"c":{}}"#.as_slice(),
        ]
        .concat()
    };
    run(vec![
        refuse("a byte that is not UTF-8", bytes(b"\xff"), NotCanonical),
        refuse(
            "a continuation byte with no lead",
            bytes(b"\x80"),
            NotCanonical,
        ),
        refuse(
            "a sequence that is cut off",
            bytes(b"\xe2\x82"),
            NotCanonical,
        ),
        refuse("an overlong 2-byte form", bytes(b"\xc0\x80"), NotCanonical),
        refuse(
            "an overlong 3-byte form",
            bytes(b"\xe0\x80\x80"),
            NotCanonical,
        ),
        refuse(
            "a surrogate written in UTF-8",
            bytes(b"\xed\xa0\x80"),
            NotCanonical,
        ),
        refuse(
            "a code point past U+10FFFF",
            bytes(b"\xf4\x90\x80\x80"),
            NotCanonical,
        ),
        refuse("a raw control character", bytes(b"\x01"), NotCanonical),
        refuse("a raw tab", bytes(b"\t"), NotCanonical),
        refuse("a raw line feed", bytes(b"\n"), NotCanonical),
        refuse("a solidus escape", bytes(br"\/"), NotCanonical),
        refuse(
            "an escape of a character that is written as itself",
            bytes(&esc("0041")),
            NotCanonical,
        ),
        refuse("an escape of U+007F", bytes(br"\u007f"), NotCanonical),
        refuse(
            "an upper-case hexadecimal digit",
            bytes(br"\u001F"),
            NotCanonical,
        ),
        refuse(
            "a long escape of a character that has a short form",
            bytes(br"\u000a"),
            NotCanonical,
        ),
        refuse(
            "a long escape of the backspace",
            bytes(br"\u0008"),
            NotCanonical,
        ),
        refuse(
            "a surrogate written as an escape",
            bytes(br"\ud800"),
            NotCanonical,
        ),
        refuse(
            "a pair of surrogates written as escapes",
            bytes(&[esc("d83d"), esc("de00")].concat()),
            NotCanonical,
        ),
        refuse("an escape that is cut off", bytes(br"\u00"), NotCanonical),
        refuse(
            "an escape with a character that is not hexadecimal",
            bytes(br"\u00zz"),
            NotCanonical,
        ),
        refuse("an escape that does not exist", bytes(br"\x"), NotCanonical),
        refuse(
            "an escape of the escape character alone",
            &br#"{"a":"\"#[..],
            NotCanonical,
        ),
        refuse(
            "an escape of a letter in a key",
            [
                br#"{""#.to_vec(),
                esc("0061"),
                br#"":"x","b":[],"c":{}}"#.to_vec(),
            ]
            .concat(),
            NotCanonical,
        ),
    ]);
}

#[test]
fn a_document_over_a_cap_is_refused_as_a_limit() {
    let over = |limits: Limits, name, doc: &[u8]| refuse(name, doc, Limit).under(limits);
    let long_b = format!(
        r#"{{"a":"x","b":[{}],"c":{{}}}}"#,
        vec![r#""x""#; 2000].join(",")
    );
    let heavy_b = format!(
        r#"{{"a":"x","b":[{}],"c":{{}}}}"#,
        vec![format!(r#""{}""#, "y".repeat(1000)); 10].join(",")
    );
    run(vec![
        over(
            Limits {
                max_bytes: MINIMAL.len() - 1,
                ..BASE
            },
            "1 byte over the cap on bytes",
            MINIMAL,
        ),
        over(
            Limits {
                max_depth: 2,
                ..BASE
            },
            "an array nested deeper than the cap",
            &with(r#""k":[[]]"#),
        ),
        over(
            Limits {
                max_depth: 0,
                ..BASE
            },
            "the document itself with no depth allowed",
            MINIMAL,
        ),
        over(
            Limits { max_key: 2, ..BASE },
            "a key of a map over the cap",
            &with(r#""j":{"abc":1}"#),
        ),
        over(
            Limits { max_key: 3, ..BASE },
            "a key over the cap by its escapes",
            &with(r#""j":{"\n\n":1}"#),
        ),
        over(
            Limits { max_key: 5, ..BASE },
            "a key that the type lacks, over the cap",
            &with(r#""abcdef":1"#),
        ),
        over(
            Limits {
                max_string: 2,
                ..BASE
            },
            "a string over the cap",
            &with(r#""h":"abc""#),
        ),
        over(
            Limits {
                max_string: 3,
                ..BASE
            },
            "a string over the cap by its escapes",
            &with(r#""h":"\n\n""#),
        ),
        over(
            Limits {
                max_string: 2,
                ..BASE
            },
            "a decimal string over the cap",
            &with(r#""g":"123""#),
        ),
        over(
            Limits {
                max_entries: 2,
                ..BASE
            },
            "an array over the cap on entries",
            &with_b(r#""x","y","z""#),
        ),
        over(
            Limits {
                max_entries: 2,
                ..BASE
            },
            "a map over the cap on entries",
            &br#"{"a":"x","b":[],"c":{"p":1,"q":2,"r":3}}"#[..],
        ),
        over(
            Limits {
                max_entries: 2,
                ..BASE
            },
            "an array whose third entry is cut off",
            &br#"{"a":"x","b":["x","y","#[..],
        ),
        over(
            BASE,
            "an array over the cap of its field",
            &with(r#""i":["x","y","z"]"#),
        ),
        over(
            Limits {
                max_entries: 1,
                ..BASE
            },
            "a cap of a field that the cap on entries lowers",
            &with(r#""i":["x","y"]"#),
        ),
        over(
            BASE,
            "a map over the cap of its field",
            &with(r#""j":{"p":1,"q":2,"r":3}"#),
        ),
        over(
            BASE,
            "an inner array over the cap of its field",
            &with(r#""k":[["a","b","c"]]"#),
        ),
        over(
            BASE,
            "an outer array over the cap of its field",
            &with(r#""k":[[],[],[],[]]"#),
        ),
        over(
            Limits {
                max_values: 3,
                ..BASE
            },
            "1 value over the cap on values",
            MINIMAL,
        ),
        over(
            Limits {
                max_held: 100,
                ..BASE
            },
            "an object whose slots pass the memory bound",
            MINIMAL,
        ),
        over(
            roomy_but_held(64 << 10),
            "an array that grows past the memory bound",
            long_b.as_bytes(),
        ),
        over(
            roomy_but_held(8 << 10),
            "strings that grow past the memory bound",
            heavy_b.as_bytes(),
        ),
        over(
            roomy_but_held(held_without_keys() + KEY_CHARGE / 2),
            "keys that grow past the memory bound",
            &doc_with_keys(),
        ),
    ]);
}

/// Caps that no document of the memory tests reaches, except the bound on held memory.
fn roomy_but_held(max_held: usize) -> Limits {
    Limits {
        max_held,
        max_entries: 5000,
        max_values: 100_000,
        max_string: 2000,
        ..BASE
    }
}

/// A document whose map `c` has 60 keys of 60 bytes.
fn doc_with_keys() -> Vec<u8> {
    let members: Vec<String> = (0..60).map(|i| format!(r#""{i:060}":1"#)).collect();
    format!(r#"{{"a":"x","b":[],"c":{{{}}}}}"#, members.join(",")).into_bytes()
}

/// What the reader charges for the 60 keys of `doc_with_keys`: their bytes, and 16 for each allocation.
const KEY_CHARGE: usize = 60 * (60 + 16);

/// What the reader charges for `doc_with_keys` apart from its keys, by the table in the reader's source: a slot for each
/// field of `FIELDS`, the string `a`, and the array of members, which grows from 4 to 64 by doubling with each size
/// charged. It is computed from the size of a value, so that resizing `Value` does not break a bound that no rule
/// changed. A bound between this and this plus `KEY_CHARGE` refuses the document only when its keys are charged too.
fn held_without_keys() -> usize {
    let slots = FIELDS.len() * size_of::<Option<Value>>() + 16;
    let string = 1 + 16;
    let members: usize = [4, 8, 16, 32, 64]
        .iter()
        .map(|capacity| capacity * size_of::<(String, Value)>() + 16)
        .sum();
    slots + string + members
}

#[test]
fn the_memory_bound_lets_a_document_inside_it_through() {
    let items = vec![r#""x""#; 2000].join(",");
    run(vec![
        accept("2000 short strings under a roomy bound", with_b(&items))
            .under(roomy_but_held(1 << 20)),
        accept("60 long keys under a roomy bound", doc_with_keys()).under(roomy_but_held(1 << 20)),
    ]);
}

#[test]
fn a_map_key_that_had_escapes_is_charged_at_its_capacity_and_not_its_length() {
    // 34 characters either way. The escaped key is built by doubling, so it is held in 66 bytes, and the plain key
    // is borrowed from the document and then copied to exactly 34.
    let plain = with(&format!(r#""j":{{"{}":1}}"#, "k".repeat(34)));
    let escaped = with(&format!(r#""j":{{"{}\n":1}}"#, "k".repeat(33)));
    assert!(
        charged(&escaped, &FIELDS, &BASE) > charged(&plain, &FIELDS, &BASE),
        "a key with an escape was charged no more than a plain key of the same length"
    );
}

#[test]
fn typed_access_returns_what_was_read_and_the_empty_value_of_what_was_left_out() {
    let all = with(
        r#""d":true,"e":1,"f":-1,"g":"18446744073709551615","h":"y","i":["p","q"],"j":{"k":1},"k":[["a"],[]],"l":{"s":"z"},"m":{},"n":[0,-5],"o":["0","18446744073709551615"]"#,
    );
    let o = read(&all, &BASE, &FIELDS).expect("a canonical document");
    assert_eq!(o.string("a").unwrap(), "x");
    assert!(o.boolean("d").unwrap());
    assert_eq!(o.uint("e").unwrap(), 1);
    assert_eq!(o.int("f").unwrap(), -1);
    assert_eq!(o.uint("g").unwrap(), u64::MAX);
    let numbers = (o.list("n").unwrap(), o.list("o").unwrap());
    assert_eq!(
        (
            numbers.0[1].as_int().unwrap(),
            numbers.1[1].as_uint().unwrap()
        ),
        (-5, u64::MAX)
    );
    assert_eq!(o.string("h").unwrap(), "y");
    let texts: Vec<&str> = o
        .list("i")
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(texts, ["p", "q"]);
    let members = o.map("j").unwrap();
    assert_eq!(
        (members[0].0.as_str(), members[0].1.as_uint().unwrap()),
        ("k", 1)
    );
    let rows = o.list("k").unwrap();
    assert_eq!(
        (
            rows[0].as_list().unwrap().len(),
            rows[1].as_list().unwrap().len()
        ),
        (1, 0)
    );
    let scalars = o.optional_object("l").unwrap().unwrap();
    assert_eq!(
        (scalars.string("s").unwrap(), scalars.uint("n").unwrap()),
        ("z", 0)
    );
    assert!(o.optional_object("m").unwrap().is_some());
    let holder = read(br#"{"o":{"s":"w"}}"#, &BASE, &HOLDS_OBJECT).expect("a canonical document");
    assert_eq!(holder.object("o").unwrap().string("s").unwrap(), "w");

    let minimal = read(MINIMAL, &BASE, &FIELDS).expect("a canonical document");
    assert_eq!(minimal.string("h").unwrap(), "");
    assert!(!minimal.boolean("d").unwrap());
    assert_eq!(minimal.uint("g").unwrap(), 0);
    assert!(minimal.list("i").unwrap().is_empty());
    assert!(minimal.map("j").unwrap().is_empty());
    assert!(minimal.optional_object("l").unwrap().is_none());
}

#[test]
fn a_typed_accessor_used_wrongly_reports_schema_misuse_and_never_a_fault_of_the_document() {
    let doc = with(r#""l":{"s":"z"},"n":[1]"#);
    let o = read(&doc, &BASE, &FIELDS).expect("a canonical document");
    let element = &o.list("n").unwrap()[0];
    let reasons = [
        (
            "a name that is not in the schema",
            o.string("zz").unwrap_err().reason(),
        ),
        (
            "a number read as a string",
            o.string("e").unwrap_err().reason(),
        ),
        (
            "an unsigned field read as signed",
            o.int("e").unwrap_err().reason(),
        ),
        (
            "a string read as an object",
            o.optional_object("a").unwrap_err().reason(),
        ),
        (
            "an optional object read as required, which the document wrote",
            o.object("l").unwrap_err().reason(),
        ),
        (
            "an element read as another type",
            element.as_str().unwrap_err().reason(),
        ),
    ];
    for (name, got) in reasons {
        assert_eq!(got, SchemaMisuse, "{name}");
    }
}

#[test]
fn a_string_is_read_with_its_escapes_resolved() {
    let doc = [
        br#"{"a":""#.to_vec(),
        esc("001f"),
        br#"\n\"\\/"#.to_vec(),
        "\u{e9}".as_bytes().to_vec(),
        br#"","b":[],"c":{}}"#.to_vec(),
    ]
    .concat();
    let o = read(&doc, &BASE, &FIELDS).expect("a canonical document");
    assert_eq!(o.string("a").unwrap(), "\u{1f}\n\"\\/\u{e9}");
}

static TWICE: [Field; 2] = [Field::required("a", STR), Field::required("a", STR)];
static UNORDERED: [Field; 2] = [Field::required("b", STR), Field::required("a", STR)];
static EMPTY_NAME: [Field; 1] = [Field::required("", STR)];
static QUOTE_NAME: [Field; 1] = [Field::required("a\"b", STR)];
static BACKSLASH_NAME: [Field; 1] = [Field::required("a\\b", STR)];
static CONTROL_NAME: [Field; 1] = [Field::required("a\tb", STR)];
static DELETE_NAME: [Field; 1] = [Field::required("a\u{7f}", STR)];
static NON_ASCII_NAME: [Field; 1] = [Field::required("\u{e9}", STR)];
static ZERO_LIST: [Field; 1] = [Field::required("a", Schema::list_at_most(&STR, 0))];
static ZERO_MAP: [Field; 1] = [Field::required("a", Schema::map_at_most(&STR, 0))];
static ZERO_INSIDE_ROW: [Field; 1] = [Field::required("a", Schema::list(&ZERO_ROW))];
const ZERO_ROW: Schema = Schema::list_at_most(&STR, 0);
static TWICE_INSIDE_OBJECT: [Field; 1] = [Field::required("a", Schema::Object(&TWICE))];
static TWICE_INSIDE_LIST: [Field; 1] =
    [Field::required("a", Schema::list(&Schema::Object(&TWICE)))];
/// A type that contains itself, as a tree does.
static TREE: [Field; 1] = [Field::optional(
    "kids",
    Schema::list(&Schema::Object(&TREE)),
)];

#[test]
fn check_schema_refuses_a_name_that_is_not_plain_or_is_twice_or_out_of_order_and_a_cap_of_0() {
    for (name, fields) in [
        ("a name written twice", &TWICE[..]),
        ("names out of order", &UNORDERED[..]),
        ("an empty name", &EMPTY_NAME[..]),
        ("a name with a quote", &QUOTE_NAME[..]),
        ("a name with a backslash", &BACKSLASH_NAME[..]),
        ("a name with a control character", &CONTROL_NAME[..]),
        ("a name with DEL", &DELETE_NAME[..]),
        ("a name that is not ASCII", &NON_ASCII_NAME[..]),
        ("a list capped at 0", &ZERO_LIST[..]),
        ("a map capped at 0", &ZERO_MAP[..]),
        ("a list capped at 0 inside a list", &ZERO_INSIDE_ROW[..]),
        ("a name twice inside an object", &TWICE_INSIDE_OBJECT[..]),
        (
            "a name twice inside a list of objects",
            &TWICE_INSIDE_LIST[..],
        ),
    ] {
        assert!(check_schema(fields).is_err(), "{name} was accepted");
    }
    assert!(
        check_schema(&TREE).is_ok(),
        "a type that contains itself is a valid schema, and its check ends"
    );
}

#[test]
fn a_refusal_carries_its_reason_by_the_name_of_the_corpus_and_the_byte_it_was_found_at() {
    let cut = br#"{"a":"x","b":[],"c":{},"zz":"#;
    let err = read(cut, &BASE, &FIELDS).unwrap_err();
    assert_eq!(
        (err.reason().name(), err.offset()),
        ("UnknownField", Some(cut.len()))
    );
    assert_eq!(
        err.to_string(),
        format!(
            "UnknownField: a key that the type does not have at byte {}",
            cut.len()
        )
    );
    for (reason, name) in [
        (NotCanonical, "NotCanonical"),
        (DuplicateKey, "DuplicateKey"),
        (UnknownField, "UnknownField"),
        (MissingField, "MissingField"),
        (FieldType, "FieldType"),
        (Limit, "Limit"),
        (SchemaMisuse, "SchemaMisuse"),
    ] {
        assert_eq!(reason.name(), name);
    }
}
