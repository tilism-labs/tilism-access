//! The agent keys that `decode` names for a policy (signer.md, "An agent's key"): the key of each agent that the policy adds
//! or whose key it replaces, against the stored policy, so that the app asks the owner for the pairing code of each. The
//! policy goes through `sign --message-stdin` and through `sign-publish` as the pair of a publish, and both give the same
//! list. The baseline is the kit's version 1, whose agents are `agent-m` (an RSA key) and `agent-n`. The builders are
//! written apart from the code under test on purpose.

mod common;
mod publish_kit;
mod stdin;

use common::{corpus_key, fido_twin, generated_key, quoted};
use publish_kit::{POLICY, Rows, World, next};
use stdin::stdin;
use tlmaccess_decode::{Decoded, Refusal, Subcommand, decode};

const AGENT_N: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINZpJ8n4XlnaUzhkvE3f+XmXFdrEXer9y/mxAMSiMhCo k11";

type Named = Result<Vec<(String, String)>, String>;

/// The name and key line of each agent key that `result` names, or the refusal as text.
fn named(result: Result<Decoded, Refusal>) -> Named {
    result
        .map(|decoded| {
            decoded
                .agent_keys()
                .iter()
                .map(|key| (key.name().to_owned(), key.line().to_owned()))
                .collect()
        })
        .map_err(|refusal| refusal.to_string())
}

fn keys(agents: &[(&str, &str)]) -> Vec<(String, String)> {
    agents
        .iter()
        .map(|(name, line)| ((*name).to_owned(), (*line).to_owned()))
        .collect()
}

/// `agent-n` as the baseline writes it.
fn agent_n() -> String {
    format!(r#""agent-n":{{"key":{}}}"#, quoted(AGENT_N))
}

/// The edit that writes `agent-n` as `to`.
fn rewrite_n(to: &str) -> (String, String) {
    (agent_n(), to.to_owned())
}

/// The edit that adds the agent `name` with `key` after `agent-n`.
fn add(name: &str, key: &str) -> (String, String) {
    rewrite_n(&format!(
        r#"{},"{name}":{{"key":{}}}"#,
        agent_n(),
        quoted(key)
    ))
}

/// The policy after the baseline, through `sign --message-stdin`.
fn signed(world: &World, edits: &[(&str, &str)]) -> Named {
    let text = next(&world.v1, &world.v1, 2, edits);
    named(decode(
        Subcommand::Sign {
            message_stdin: true,
        },
        &world.context(),
        &stdin(POLICY, text.as_bytes()),
    ))
}

/// The policy after the baseline, as the pair of a `sign-publish`.
fn published(world: &World, edits: &[(&str, &str)]) -> Named {
    let (_, request) = world.pair(edits);
    named(decode(
        Subcommand::SignPublish,
        &world.context(),
        &request.bytes(),
    ))
}

#[test]
fn a_policy_names_the_agent_keys_it_adds_or_replaces_and_no_other_through_sign_and_sign_publish() {
    let world = World::new();
    let rsa = corpus_key("rsa-2048");
    let (added, replaced, swapped) = (
        format!("{} k12", generated_key(43)),
        format!("{} k11", generated_key(44)),
        format!("{} k13", generated_key(45)),
    );
    let cases = [
        (
            "an agent is added",
            vec![add("agent-o", &added)],
            keys(&[("agent-o", &added)]),
        ),
        (
            "an agent's key is replaced",
            vec![(AGENT_N.to_owned(), replaced.clone())],
            keys(&[("agent-n", &replaced)]),
        ),
        (
            "an agent changes only its from",
            vec![rewrite_n(&format!(
                r#""agent-n":{{"from":"192.0.2.9","key":{}}}"#,
                quoted(AGENT_N)
            ))],
            keys(&[]),
        ),
        (
            "an agent's key becomes its FIDO twin, which is the same holder",
            vec![(AGENT_N.to_owned(), fido_twin(AGENT_N))],
            keys(&[]),
        ),
        (
            "an agent is removed",
            vec![(format!(",{}", agent_n()), String::new())],
            keys(&[]),
        ),
        (
            "an added and a replaced agent come in the order of their names",
            vec![(rsa.clone(), swapped.clone()), add("agent-o", &added)],
            keys(&[("agent-m", &swapped), ("agent-o", &added)]),
        ),
    ];
    let mut rows = Rows::default();
    for (name, edits, named_keys) in &cases {
        let want = Ok(named_keys.clone());
        let edits: Vec<(&str, &str)> = edits
            .iter()
            .map(|(from, to)| (from.as_str(), to.as_str()))
            .collect();
        rows.is(&format!("{name}, signed"), &signed(&world, &edits), &want);
        rows.is(
            &format!("{name}, published"),
            &published(&world, &edits),
            &want,
        );
    }
    rows.end();
}

#[test]
fn a_first_policy_names_the_key_of_every_agent_through_sign_and_sign_first_publish() {
    let world = World::new();
    let want = Ok(keys(&[
        ("agent-m", &corpus_key("rsa-2048")),
        ("agent-n", AGENT_N),
    ]));
    let signed = named(decode(
        Subcommand::Sign {
            message_stdin: true,
        },
        &world.first_context(),
        &stdin(POLICY, world.v1.as_bytes()),
    ));
    let published = named(decode(
        Subcommand::SignFirstPublish,
        &world.first_context(),
        &world.first_pair().bytes(),
    ));
    let mut rows = Rows::default();
    rows.is("signed", &signed, &want);
    rows.is("published", &published, &want);
    rows.end();
}
