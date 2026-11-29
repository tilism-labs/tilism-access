//! `who_can_log_in` through the library's public entry point. The policy is the corpus's accepting `policy-accept-base`
//! and the base of its server `s2` is the corpus's accepting `grants-accept-base`, which the 2 documents' tenant and server
//! tie together. The policy gives the owner `deploy` on every server and `agent-m` the account `logs` by a routine grant,
//! and `root` on `s2` by an approval grant and by an envelope grant, which `s2`'s `root_account` bars. The base gives the
//! delegation `ci` principals under `deploy`.

mod common;

use std::fs;

use common::corpus;
use sha2::{Digest, Sha256};
use tlmaccess_decode::{
    BundleHead, LoginSource, PolicyHead, Quoted, Refusal, StoredFault, Text, who_can_log_in,
};

fn read(path: &str) -> Vec<u8> {
    let path = corpus().join(path);
    fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn policy() -> PolicyHead {
    policy_edited(&[])
}

/// The corpus policy with each `(from, to)` edit made, where `from` is in the policy once.
fn policy_edited(edits: &[(&str, &str)]) -> PolicyHead {
    let mut text = String::from_utf8(read("policydoc/msg/policy-accept-base.json"))
        .expect("the corpus policy is text");
    for (from, to) in edits {
        assert_eq!(
            text.matches(from).count(),
            1,
            "the edit {from} is made to the corpus policy once"
        );
        text = text.replace(from, to);
    }
    let text = text.into_bytes();
    PolicyHead::new(1, &Sha256::digest(&text), text).expect("a hash of 32 bytes")
}

/// The base of `s2` at its version.
fn base() -> BundleHead {
    let text = read("bundle/msg/grants-accept-base.json");
    BundleHead::new(2, &Sha256::digest(&text), text).expect("a hash of 32 bytes")
}

/// A store that gives `head` for every server it is asked about, or none.
fn store(head: Option<BundleHead>) -> impl Fn(&str) -> Result<Option<BundleHead>, Refusal> {
    move |_| Ok(head.clone())
}

/// A line as (source, principal, who, until, sentence).
type Line<'a> = (LoginSource, &'a str, &'a str, Option<i64>, &'a str);

/// The edits that take `root_account` from s2 and make the approval grant for `ops`, so that the envelope grant for root
/// is the only grant that gives root there.
const NO_ROOT_ACCOUNT: [(&str, &str); 2] = [
    (r#""root_account":"admin","#, ""),
    (
        r#""approval":"required","as":"root""#,
        r#""approval":"required","as":"ops""#,
    ),
];

#[test]
fn a_server_with_a_base_lists_the_owner_then_the_agents_then_the_delegates() {
    let owner = (
        LoginSource::Owner,
        "deploy",
        "owner",
        None,
        "The owner can log in as deploy.",
    );
    let logs = (
        LoginSource::Agent,
        "logs",
        "agent-m",
        None,
        "Agent agent-m can log in as logs.",
    );
    let ops = (
        LoginSource::Agent,
        "ops",
        "agent-m",
        None,
        "Agent agent-m can log in as ops.",
    );
    let root = (
        LoginSource::Agent,
        "root",
        "agent-m",
        None,
        "Agent agent-m can log in as root.",
    );
    // The base ends at 2,000,000,000, before its delegation `ci` does, at 4,000,000,000.
    let delegate = (
        LoginSource::Delegated,
        "deploy",
        "ci",
        Some(2_000_000_000),
        "Delegate ci can log in as deploy until 2033-05-18 03:33 UTC.",
    );
    // The source comes first, then the account, so the delegate's `deploy` sorts after the agents' accounts.
    let rows = [
        (
            "s2 has a root account, so the approval and envelope grants for root give no line",
            policy(),
            vec![owner, logs, delegate],
        ),
        (
            "s2 has none, so the approval, routine and envelope grants each give a line",
            policy_edited(&NO_ROOT_ACCOUNT),
            vec![owner, logs, ops, root, delegate],
        ),
    ];
    let mut wrong = Vec::new();
    for (name, head, want) in rows {
        let logins = who_can_log_in(&head, "s2", &store(Some(base()))).expect("the logins of s2");
        let got: Vec<Line> = logins
            .lines
            .iter()
            .map(|line| {
                (
                    line.source,
                    line.principal.as_str(),
                    line.who.as_str(),
                    line.until,
                    line.sentence.as_str(),
                )
            })
            .collect();
        if got != want || logins.none_held.is_some() {
            wrong.push(format!("{name}: got {got:?}, want {want:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "rows that are wrong:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn a_server_with_no_base_lists_nothing_and_says_so() {
    let logins = who_can_log_in(&policy(), "s2", &store(None)).expect("an answer with none held");
    assert!(logins.lines.is_empty(), "{:?}", logins.lines);
    assert_eq!(
        logins.none_held.as_ref().map(Text::as_str),
        Some("This device cannot show yet who can log in to s2.")
    );
}

#[test]
fn a_server_the_policy_lacks_and_a_base_that_is_not_what_its_head_says_are_refused() {
    let unhashed = {
        let document = base().document().to_vec();
        BundleHead::new(2, &[0; 32], document).expect("a hash of 32 bytes")
    };
    let rows = [
        (
            "a server that the policy does not list",
            "s9",
            base(),
            Refusal::UnlistedServer(Quoted::new("s9")),
        ),
        (
            "a base that does not hash to its hash",
            "s2",
            unhashed,
            Refusal::StoredBundle(StoredFault::HashMismatch),
        ),
    ];
    let mut wrong = Vec::new();
    for (name, server, head, refusal) in rows {
        let got = who_can_log_in(&policy(), server, &store(Some(head)));
        let want = Err(refusal);
        if got != want {
            wrong.push(format!("{name}: got {got:?}, want {want:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "rows that are wrong:\n{}",
        wrong.join("\n")
    );
}
