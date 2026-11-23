//! The `pairing` family of the corpus (testvectors/README.md, "The pairing family"), run through the decoder's
//! `pairing` module. Each computation must give the case's `hash`, `code` and `preimage` byte for byte, wherever the case
//! sets them, and each read must give the case's normalized code or refuse with `Typo`.

mod common;
mod family;

use common::{MANIFEST_LIMITS, hex, manifest, unhex};
use tlmaccess_decode::canonical::{Field, Object, Schema, read};
use tlmaccess_decode::pairing::{
    self, Flow, Hashed, Inputs, Typo, code, commitment, confirmation, read_typed,
};

const FAMILY: &str = "pairing";
const STR: Schema = Schema::Str;
const CASE: [Field; 8] = [
    Field::optional("code", STR),
    Field::required("function", STR),
    Field::optional("hash", STR),
    Field::required("id", STR),
    Field::required("inputs", Schema::map(&STR)),
    Field::optional("preimage", STR),
    Field::optional("reason", STR),
    Field::required("want", STR),
];
static CASES: [Field; 1] = [Field::required(
    "cases",
    Schema::list(&Schema::Object(&CASE)),
)];

#[test]
fn every_pairing_case_gives_its_hash_code_and_preimage_or_its_typo() {
    let manifest = manifest(FAMILY, &CASES);
    let failures = family::failures(manifest.list("cases").unwrap(), |_, case| run(case));
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn a_case_that_the_runner_cannot_run_fails_and_says_why() {
    let rows = [
        (
            "a function of no case",
            r#"{"function":"hash","id":"hash-x","inputs":{},"want":"accept"}"#,
            "is no function of the family",
        ),
        (
            "an input that no function reads",
            r#"{"code":"65E6H7P0","function":"read","id":"read-accept-x","inputs":{"typed":"3635453648375030","typo":"30"},"want":"accept"}"#,
            "is no input of the family",
        ),
        (
            "a commit with no hash",
            r#"{"function":"commit","id":"commit-x","inputs":{},"want":"accept"}"#,
            "a commit case gives no hash",
        ),
        (
            "a code with no code",
            r#"{"function":"code","hash":"00","id":"code-x","inputs":{},"want":"accept"}"#,
            "a code case gives no code",
        ),
    ];
    for (name, case, why) in rows {
        let listed = read(
            format!(r#"{{"cases":[{case}]}}"#).as_bytes(),
            &MANIFEST_LIMITS,
            &CASES,
        )
        .unwrap_or_else(|err| panic!("{name}: {err}"));
        let failures = family::failures(listed.list("cases").unwrap(), |_, case| run(case));
        assert!(
            matches!(failures.as_slice(), [failure] if failure.contains(why)),
            "{name}: {failures:?}"
        );
    }
}

/// The inputs of a case as bytes, which the case writes as text, hex or a hash (testvectors/README.md, "The pairing
/// family", `inputs`). An input that a case leaves out is empty.
#[derive(Default)]
struct Given<'a> {
    flow: &'a str,
    tenant: &'a str,
    run_id: &'a str,
    device: &'a str,
    joiner_key: Vec<u8>,
    commit_nonce: Vec<u8>,
    answer_nonce: Vec<u8>,
    head: Vec<u8>,
    typed: Vec<u8>,
}

impl<'a> Given<'a> {
    fn of(case: &'a Object) -> Result<Self, String> {
        let mut given = Self::default();
        for (name, value) in case.map("inputs").map_err(|err| err.to_string())? {
            let value = value.as_str().map_err(|err| err.to_string())?;
            match name.as_str() {
                "flow" => given.flow = value,
                "tenant" => given.tenant = value,
                "run_id" => given.run_id = value,
                "device" => given.device = value,
                "joiner_key" => given.joiner_key = unhex(value)?,
                "commit_nonce" => given.commit_nonce = unhex(value)?,
                "answer_nonce" => given.answer_nonce = unhex(value)?,
                "head" => {
                    let digits = value
                        .strip_prefix("sha256:")
                        .ok_or_else(|| format!("the head {value:?} is not sha256:"))?;
                    given.head = unhex(digits)?;
                }
                "typed" => given.typed = unhex(value)?,
                other => return Err(format!("the input {other} is no input of the family")),
            }
        }
        Ok(given)
    }

    fn inputs(&self) -> Result<Inputs<'_>, String> {
        Ok(Inputs {
            flow: Flow::parse(self.flow)
                .ok_or_else(|| format!("the flow {:?} is no flow of pairing.md", self.flow))?,
            tenant: self.tenant,
            run_id: self.run_id,
            device: self.device,
            joiner_key: &self.joiner_key,
            commit_nonce: &self.commit_nonce,
            answer_nonce: &self.answer_nonce,
            head: &self.head,
        })
    }
}

fn run(case: &Object) -> Result<(), String> {
    let field = |name: &str| case.string(name).map_err(|err| err.to_string());
    let given = Given::of(case)?;
    let function = field("function")?;
    if function == "read" {
        return hold_read(
            field("want")?,
            read_typed(&given.typed),
            field("code")?,
            field("reason")?,
        );
    }
    let compute: fn(&Inputs<'_>) -> Result<Hashed, pairing::RunIdFault> = match function {
        "commit" => commitment,
        "code" => code,
        "confirm" => confirmation,
        other => return Err(format!("the function {other} is no function of the family")),
    };
    if field("want")? != "accept" {
        return Err("a computation always accepts".to_owned());
    }
    // The README sets the hash of every commit and the code of every code and confirmation, so a case without it has
    // nothing to compare.
    let required = if function == "commit" { "hash" } else { "code" };
    if field(required)?.is_empty() {
        return Err(format!("a {function} case gives no {required}"));
    }
    let hashed = compute(&given.inputs()?).map_err(|err| err.to_string())?;
    // A commitment is its hash, and only a code and a confirmation are written as a code.
    let written = (function != "commit").then(|| hashed.code().to_string());
    for (name, got) in [
        ("hash", Some(hex(hashed.hash()))),
        ("code", written),
        ("preimage", Some(hex(hashed.input()))),
    ] {
        let want = field(name)?;
        match got {
            Some(got) if want.is_empty() || got == want => {}
            Some(got) => return Err(format!("its {name} is {got}, not {want}")),
            None if want.is_empty() => {}
            None => {
                return Err(format!(
                    "a {function} has no {name}, and the case gives {want}"
                ));
            }
        }
    }
    Ok(())
}

fn hold_read(
    want: &str,
    got: Result<pairing::Code, Typo>,
    normalized: &str,
    reason: &str,
) -> Result<(), String> {
    match (want, got) {
        ("accept", Ok(got)) if got.as_str() == normalized => Ok(()),
        ("refuse", Err(Typo)) if reason == "Typo" => Ok(()),
        (want, got) => Err(format!("wanted {want} {normalized}{reason}, got {got:?}")),
    }
}
