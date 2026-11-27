//! The `signer` family of the corpus (testvectors/README.md, "The signer family"), run through `decode`, the helper's
//! entry, for the subcommand of each case.
//!
//! Every case must reach its verdict. A refusal must start its stderr with the case's `answer` and be refused for what
//! Go's `reason` names. An accept must sign exactly the bytes that signer.md frames for its call, and a `sign-host-certs`
//! accept must answer Go's digest line. Every case must also answer exactly its fixture in `tests/fixtures/signer/`,
//! which is the decoder's own: the description, the namespaces of what it signs and the agent keys of an accept, or the
//! stderr of a refusal.

mod common;
mod family;

use std::fmt::Write as _;
use std::fs;
use std::sync::Arc;

use common::{MANIFEST_LIMITS, corpus, corpus_key, held_bases, manifest};
use sha2::{Digest, Sha256};
use tlmaccess_decode::canonical::{Field, Limits, Object, Schema, read};
use tlmaccess_decode::follow::{Origin, Verdict};
use tlmaccess_decode::policy::{NAMESPACE, Policy};
use tlmaccess_decode::{
    Context, Decoded, Description, KeyLine, KeyRole, PolicyHead, PublishFault, Refusal, Subcommand,
    ToSign, decode,
};

const FAMILY: &str = "signer";
const STR: Schema = Schema::Str;
const CASE: [Field; 7] = [
    Field::optional("answer", STR),
    Field::required("argv", Schema::list(&STR)),
    Field::optional("digest", STR),
    Field::required("files", Schema::map(&STR)),
    Field::required("id", STR),
    Field::optional("reason", STR),
    Field::required("want", STR),
];
static CASES: [Field; 1] = [Field::required(
    "cases",
    Schema::list(&Schema::Object(&CASE)),
)];
static CONTEXT: [Field; 3] = [
    Field::optional("held_tenants", Schema::list(&STR)),
    Field::required("now", Schema::Uint),
    Field::required("role", STR),
];
/// The helper's key in every case (testvectors/README.md, "The signer family").
const HELPER_KEY: &str = "ecdsa-p256";
/// The answer of a refusal whose stderr starts with none of the answers of signer.md's table.
const OTHER: &str = "other";
/// The accepts that carry a dropped key's entries and record pairs ("The dropped keys' records"), which the decoder
/// checks and does not describe yet, so it answers them as framing. Piece 3 of access#902 describes them and retires this
/// list. A carry case that is not listed here is run, so a new accept fails until it is listed or described.
const CARRY_CASES: [&str; 2] = [
    "sign-publish-accept-carry-listed-record-entry-and-retire-pairs",
    "sign-publish-accept-carry-server-pair-for-listed-entry-with-of",
];

/// The accept of a later policy, which the rows of the corpus describe against the stored version before it. Run again
/// with nothing stored, a `sign --message-stdin` of the same policy reaches the one headline that no accept of the
/// corpus does, which says the signatures it needs are set by a version that this device has not seen.
const UNSTORED_POLICY: &str = "sign-message-accept-policy-next";

#[test]
fn every_signer_case_reaches_its_verdict_and_the_decoders_own_fixture() {
    let manifest = manifest(FAMILY, &CASES);
    let cases = manifest.list("cases").unwrap();
    let answers = answers();
    let mut failures = family::failures(cases, |id, case| {
        if CARRY_CASES.contains(&id) {
            return Ok(());
        }
        run(id, case, &answers)
    });
    failures.extend(family::failures(cases, |id, case| {
        if id == UNSTORED_POLICY {
            hold_unstored_policy(case)
        } else {
            Ok(())
        }
    }));
    failures.extend(family::fixtures_without_a_case(FAMILY, cases));
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn a_case_that_the_runner_cannot_run_fails_and_says_why() {
    let files = r#""files":{"context":"context/sign-accept-host-cert.json","stdin":"stdin/sign-accept-host-cert.bin"}"#;
    let rows = [
        (
            "an argv of no call",
            format!(r#"{{"argv":["sign","--presence"],{files},"id":"sign-accept-host-cert","want":"accept"}}"#),
            "is no call of the family",
        ),
        (
            "a file that is not in the corpus",
            r#"{"argv":["sign"],"files":{"context":"context/sign-accept-host-cert.json","stdin":"stdin/sign-accept-gone.bin"},"id":"sign-accept-host-cert","want":"accept"}"#.to_owned(),
            "sign-accept-gone.bin",
        ),
        (
            "a case with no fixture",
            format!(r#"{{"argv":["sign"],{files},"id":"sign-accept-no-fixture","want":"accept"}}"#),
            "no fixture",
        ),
    ];
    let answers = answers();
    for (name, case, why) in rows {
        let listed = read(
            format!(r#"{{"cases":[{case}]}}"#).as_bytes(),
            &MANIFEST_LIMITS,
            &CASES,
        )
        .unwrap_or_else(|err| panic!("{name}: {err}"));
        let failures = family::failures(listed.list("cases").unwrap(), |id, case| {
            run(id, case, &answers)
        });
        assert!(
            matches!(failures.as_slice(), [failure] if failure.contains(why)),
            "{name}: {failures:?}"
        );
    }
}

#[test]
fn a_fixture_whose_case_left_the_corpus_fails() {
    let manifest = manifest(FAMILY, &CASES);
    let cases = manifest.list("cases").unwrap();
    let gone = cases[0].as_object().unwrap().string("id").unwrap();
    assert_eq!(
        family::fixtures_without_a_case(FAMILY, &cases[1..]),
        [format!(
            "the fixture {gone}.txt is of no case of the {FAMILY} family"
        )]
    );
}

/// The answers of signer.md's "Answers" table, which a helper's stderr starts with, as the table spells them.
fn answers() -> Vec<String> {
    let path = corpus().join("../spec/signer.md");
    let spec = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    let table = spec
        .split("\n## Answers\n")
        .nth(1)
        .and_then(|section| section.split("\n## ").next())
        .expect("signer.md has an Answers section");
    let answers: Vec<String> = table
        .lines()
        .filter_map(|line| line.strip_prefix("| `")?.split('`').next())
        .map(str::to_owned)
        .collect();
    assert!(
        answers.len() > 10,
        "only {} answers in signer.md's table",
        answers.len()
    );
    answers
}

fn run(id: &str, case: &Object, answers: &[String]) -> Result<(), String> {
    let argv: Vec<&str> = case
        .list("argv")
        .map_err(|err| err.to_string())?
        .iter()
        .map(|token| token.as_str().map_err(|err| err.to_string()))
        .collect::<Result<_, _>>()?;
    let subcommand = subcommand(&argv)?;
    let context = context(case)?;
    let stdin = file(case, "stdin")?.ok_or("the case names no stdin")?;
    let got = decode(subcommand, &context, &stdin);
    match (case.string("want").map_err(|err| err.to_string())?, &got) {
        ("accept", Ok(decoded)) => hold_accept(case, &argv, &stdin, decoded)?,
        ("refuse", Err(refusal)) => hold_refusal(case, answers, refusal)?,
        (want, got) => return Err(format!("wanted {want}, got {got:?}")),
    }
    let shown = match &got {
        Ok(decoded) => render(decoded),
        Err(refusal) => format!("{refusal}\n"),
    };
    let fixture = family::fixture(FAMILY, id)?;
    if shown == fixture {
        Ok(())
    } else {
        Err(format!(
            "the answer is not its fixture.\nfixture:\n{fixture}got:\n{shown}"
        ))
    }
}

/// The call of `argv` (testvectors/README.md, "The signer family", `argv`).
fn subcommand(argv: &[&str]) -> Result<Subcommand, String> {
    Ok(match argv {
        ["sign"] => Subcommand::Sign {
            message_stdin: false,
        },
        ["sign", "--message-stdin"] => Subcommand::Sign {
            message_stdin: true,
        },
        ["sign-first-publish"] => Subcommand::SignFirstPublish,
        ["sign-publish"] => Subcommand::SignPublish,
        ["sign-host-certs"] => Subcommand::SignHostCerts,
        ["sign-recovery-publish"] => Subcommand::SignRecoveryPublish,
        ["sign-move-publish"] => Subcommand::SignMovePublish,
        ["forget-first-publish", hash] => Subcommand::ForgetFirstPublish {
            hash: (*hash).to_owned(),
        },
        other => return Err(format!("the argv {other:?} is no call of the family")),
    })
}

/// The bytes of the file that `role` names in the case, or `None` when it names none.
fn file(case: &Object, role: &str) -> Result<Option<Vec<u8>>, String> {
    let files = case.map("files").map_err(|err| err.to_string())?;
    let Some((_, path)) = files.iter().find(|(name, _)| name == role) else {
        return Ok(None);
    };
    let path = corpus()
        .join(FAMILY)
        .join(path.as_str().map_err(|err| err.to_string())?);
    fs::read(&path)
        .map(Some)
        .map_err(|err| format!("{}: {err}", path.display()))
}

/// What the helper knows besides stdin: its key, its role, clock and held tenants from the context file, a second check
/// that accepts every signature, since the corpus's are its own, and the baseline when the case holds one, whose hash
/// is the SHA-256 of its bytes and whose version is the parsed document's, with the bases that `follow` from it over
/// the case's `bases` gives (testvectors/README.md, "The signer family").
fn context(case: &Object) -> Result<Context, String> {
    with_baseline(context_without_baseline(case)?, case)
}

/// The key, role, clock and held tenants of the case's context file, and the second check, with no policy stored.
fn context_without_baseline(case: &Object) -> Result<Context, String> {
    let bytes = file(case, "context")?.ok_or("the case names no context")?;
    let fields =
        read(&bytes, &Limits::GRANTS, &CONTEXT).map_err(|err| format!("the context: {err}"))?;
    let role = match fields.string("role").map_err(|err| err.to_string())? {
        "admin" => KeyRole::Admin,
        "read" => KeyRole::Read,
        other => {
            return Err(format!(
                "the context's role {other:?} is neither admin nor read"
            ));
        }
    };
    let now = fields.uint("now").map_err(|err| err.to_string())?;
    let now = i64::try_from(now).map_err(|err| format!("the context's now: {err}"))?;
    let key = KeyLine::parse(&corpus_key(HELPER_KEY)).map_err(|err| err.to_string())?;
    let tenants = fields
        .list("held_tenants")
        .map_err(|err| err.to_string())?
        .iter()
        .map(|tenant| tenant.as_str().map_err(|err| err.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    Context::new(role, &key, now)
        .with_second_verifier(Arc::new(good))
        .with_held_tenants(tenants)
        .map_err(|err| err.to_string())
}

/// The case's baseline, the bases over it and the origin that go on `context`, when the case holds a baseline.
fn with_baseline(context: Context, case: &Object) -> Result<Context, String> {
    let Some(baseline) = file(case, "baseline")? else {
        return Ok(context);
    };
    let version = Policy::parse(NAMESPACE, &baseline)
        .map_err(|err| format!("the baseline is not a policy: {err}"))?
        .doc()
        .version;
    let head = PolicyHead::new(version, &Sha256::digest(&baseline), baseline)
        .map_err(|err| err.to_string())?;
    let context = match file(case, "bases")? {
        Some(bases) => context.with_bundles(held_bases(head.clone(), &bases)),
        None => context,
    }
    .with_policy(head);
    // A context has no origin field, and only forget-first-publish reads one. The family's version 1 is the first
    // policy that this helper signed and no follow has matched, the only one that signer.md lets it forget.
    if version != 1 {
        return Ok(context);
    }
    Ok(context.with_baseline_origin(Origin::Signed {
        before: None,
        matched: false,
    }))
}

fn good(_: &str, _: &[u8], _: &[u8], _: &KeyLine) -> Verdict {
    Verdict::Good
}

fn hold_accept(
    case: &Object,
    argv: &[&str],
    stdin: &[u8],
    decoded: &Decoded,
) -> Result<(), String> {
    hold_plain_words(decoded.description())?;
    let signed: Vec<&[u8]> = decoded.to_sign().iter().map(ToSign::bytes).collect();
    let framed = to_sign(argv, stdin)?;
    if signed != framed {
        return Err(format!(
            "it signs {} items that are not the {} that signer.md frames for the call",
            signed.len(),
            framed.len()
        ));
    }
    // The tenant that the app adds to its held tenants is the head's own, whichever call answered the head.
    let head_tenant = decoded
        .policy_head()
        .map(|head| {
            Policy::parse(NAMESPACE, head.document()).map(|policy| policy.doc().tenant.clone())
        })
        .transpose()
        .map_err(|err| err.to_string())?;
    if decoded.policy_tenant() != head_tenant.as_deref() {
        return Err(format!(
            "it answers the tenant {:?} for a head whose tenant is {head_tenant:?}",
            decoded.policy_tenant()
        ));
    }
    let digest = case.string("digest").map_err(|err| err.to_string())?;
    let answered = decoded
        .host_certs()
        .map(|certs| certs.digest_line().to_owned());
    let wanted = (!digest.is_empty()).then(|| format!("digest {digest}"));
    if answered == wanted {
        Ok(())
    } else {
        Err(format!(
            "it answers the digest line {answered:?}, and Go's is {wanted:?}"
        ))
    }
}

/// Whether the case's policy, signed with nothing stored, is described in plain words. It also holds that the headline
/// is the one of a policy described in full, so that the row cannot stop reaching that branch unnoticed.
fn hold_unstored_policy(case: &Object) -> Result<(), String> {
    let stdin = file(case, "stdin")?.ok_or("the case names no stdin")?;
    let context = context_without_baseline(case)?;
    let message_stdin = Subcommand::Sign {
        message_stdin: true,
    };
    let decoded = decode(message_stdin, &context, &stdin).map_err(|refusal| refusal.to_string())?;
    let headline = decoded.description().headline();
    if !headline.contains("no policy is stored here") {
        return Err(format!("the policy is not described in full: {headline}"));
    }
    hold_plain_words(decoded.description())
}

/// Whether `word`, lower case, is one that no approval says, because the apps show the decoder's text unchanged and
/// keep them off every screen: a policy is applied and never published, and the owner is never told of a head. A
/// "publish" is banned at the start of a word, such as "published", and a "head" only as a whole word, so that
/// "headline" passes.
fn is_banned(word: &str) -> bool {
    word.starts_with("publish") || word == "head"
}

/// Whether the reason, kind, headline, change and every detail of `description` are free of the banned words (see
/// [`is_banned`]), whatever their case.
///
/// It scans the whole text, escaped document values included, since it can't tell them from the decoder's fixed text.
/// So the names of the corpus hold neither word: no tenant, server, label or key comment of its documents is
/// "publish..." or "head", and a corpus case that adds one fails here for the document's words.
fn hold_plain_words(description: &Description) -> Result<(), String> {
    let texts = [
        description.reason(),
        description.kind(),
        description.headline(),
    ]
    .into_iter()
    .chain(description.change())
    .chain(
        description
            .details()
            .iter()
            .flat_map(|detail| [detail.label(), detail.value()]),
    );
    for text in texts {
        let lowered = text.to_lowercase();
        let found = lowered
            .split(|c: char| !c.is_alphanumeric())
            .find(|word| is_banned(word));
        if let Some(word) = found {
            return Err(format!("an approval says {word:?}: {text}"));
        }
    }
    Ok(())
}

/// What signer.md says the helper signs for the call `argv` with `stdin`, in the order of its answer: the bytes to sign
/// of a plain `sign`, the preimage of `sign --message-stdin` ("`sign --message-stdin`"), the preimage of each pair and
/// the login certificate of a publish ("`sign-publish`"), the preimages of the pair of a recovery or move publish and
/// nothing of the chunks after it ("`sign-recovery-publish`" and "`sign-move-publish`"), and the certificates of
/// `sign-host-certs`, which come after the request line, the 4 chunks of the pair, the n bundles and the k host-key pairs
/// ("`sign-host-certs`").
fn to_sign<'a>(argv: &[&str], stdin: &'a [u8]) -> Result<Vec<&'a [u8]>, String> {
    Ok(match argv {
        ["sign"] => vec![stdin],
        ["sign", "--message-stdin"] => {
            let (length, rest) = length(stdin)?;
            vec![rest.get(..length).ok_or("the preimage runs past stdin")?]
        }
        // A pair's preimage is its first chunk, and a login certificate is an odd last chunk, so both are every other
        // chunk from the first.
        ["sign-first-publish" | "sign-publish"] => chunks(stdin)?.into_iter().step_by(2).collect(),
        ["sign-recovery-publish" | "sign-move-publish"] => {
            chunks(stdin)?.into_iter().take(4).step_by(2).collect()
        }
        ["sign-host-certs"] => {
            let chunks = chunks(stdin)?;
            let line = std::str::from_utf8(chunks.first().ok_or("no request line")?)
                .map_err(|err| format!("the request line: {err}"))?;
            let count = |index: usize| {
                line.split(' ')
                    .nth(index)
                    .and_then(|token| token.parse::<usize>().ok())
                    .ok_or_else(|| {
                        format!("the request line {line:?} has no count at token {index}")
                    })
            };
            let first = 1 + 4 + count(4)? + 2 * count(5)?;
            chunks.get(first..).ok_or("no certificate chunks")?.to_vec()
        }
        _ => Vec::new(),
    })
}

/// A 4-byte big-endian length and the bytes after it.
fn length(bytes: &[u8]) -> Result<(usize, &[u8]), String> {
    let (prefix, rest) = bytes.split_at_checked(4).ok_or("a length is cut short")?;
    let length = u32::from_be_bytes(prefix.try_into().expect("4 bytes"));
    Ok((usize::try_from(length).expect("a u32 fits usize"), rest))
}

/// The chunks of a batch, which run to the end of stdin (signer.md, "Notation").
fn chunks(mut stdin: &[u8]) -> Result<Vec<&[u8]>, String> {
    let mut chunks = Vec::new();
    while !stdin.is_empty() {
        let (length, rest) = length(stdin)?;
        let (chunk, rest) = rest
            .split_at_checked(length)
            .ok_or("a chunk runs past stdin")?;
        chunks.push(chunk);
        stdin = rest;
    }
    Ok(chunks)
}

fn hold_refusal(case: &Object, answers: &[String], refusal: &Refusal) -> Result<(), String> {
    let stderr = refusal.to_string();
    let answer = case.string("answer").map_err(|err| err.to_string())?;
    let starts = answers
        .iter()
        .find(|known| stderr.starts_with(known.as_str()));
    let answered = starts.map_or(OTHER, String::as_str);
    if answered != answer {
        return Err(format!("it answers {answered:?}, not {answer:?}: {stderr}"));
    }
    let reason = case.string("reason").map_err(|err| err.to_string())?;
    if refused_for(reason, cause(refusal))? {
        Ok(())
    } else {
        Err(format!(
            "Go refuses it as {reason}, and the decoder for another cause: {refusal:?}"
        ))
    }
}

/// What a batch refuses for, without the words of the batch.
fn cause(refusal: &Refusal) -> &Refusal {
    match refusal {
        Refusal::Batch { cause, .. } => cause,
        other => other,
    }
}

/// Whether `cause` is a refusal for what the Go sentinel `reason` names. An empty reason is a check that only the helper
/// makes (testvectors/README.md, "The signer family"), and it holds any cause.
fn refused_for(reason: &str, cause: &Refusal) -> Result<bool, String> {
    Ok(match reason {
        "" => true,
        // An SSHSIG preimage sent as the bytes to sign of a certificate (signer.md, "`sign`").
        "PlainSSHSIG" => matches!(cause, Refusal::PlainSshsig),
        // A request whose dropped keys' records break a check of "The dropped keys' records".
        "Carry" => matches!(cause, Refusal::Publish(PublishFault::Carry(_))),
        // A request that is not a request of its call, which is a refusal of what the request holds and never of the
        // helper's own state or of an SSHSIG sent as a certificate.
        "Shape" => !matches!(
            cause,
            Refusal::PlainSshsig
                | Refusal::OwnKey
                | Refusal::Clock
                | Refusal::TenantId
                | Refusal::HeldTenantId
                | Refusal::StoredPolicy(_)
                | Refusal::StoredBundle(_)
                | Refusal::BundleStore
                | Refusal::CertificateRecord
        ),
        other => {
            return Err(format!(
                "the reason {other} is no sentinel that this runner knows"
            ));
        }
    })
}

/// An accept as its fixture writes it: the description, then the namespace of each item that it signs (`certificate`
/// for the bytes to sign of a certificate), then each agent key.
fn render(decoded: &Decoded) -> String {
    let description = decoded.description();
    let mut out = String::new();
    for (label, text) in [
        ("reason", description.reason()),
        ("kind", description.kind()),
        ("headline", description.headline()),
        ("change", description.change().unwrap_or("(none)")),
    ] {
        writeln!(out, "{label}: {text}").expect("a write to a string");
    }
    for detail in description.details() {
        writeln!(out, "detail: {} = {}", detail.label(), detail.value())
            .expect("a write to a string");
    }
    for item in decoded.to_sign() {
        writeln!(
            out,
            "to_sign: {}",
            item.namespace().unwrap_or("certificate")
        )
        .expect("a write to a string");
    }
    for agent in decoded.agent_keys() {
        writeln!(out, "agent: {} {}", agent.name(), agent.line()).expect("a write to a string");
    }
    out
}
