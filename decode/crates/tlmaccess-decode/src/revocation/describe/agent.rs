//! The description of an agent record, which the read key signs with no prompt. Nobody reads it before the signature, so
//! it is short and the app logs it: which agents it revokes, and each entry in the details.

use std::collections::{BTreeSet, HashSet};

use super::entry::{self, Kind};
use super::{record_details, refuse};
use crate::description::{Description, Detail};
use crate::document::Fault;
use crate::refusal::Refusal;
use crate::revocation::authority::{Authority, Judged};
use crate::revocation::document::{Record, Role};
use crate::show::{counted, number, sentence_list};
use crate::text::{Text, escape};

/// How many agents the headline names. The details name the agent of every entry.
const NAMED: usize = 5;

/// Describes an agent record, and refuses one that the stored policy does not let the read key sign: a record with no
/// stored policy, one for another tenant, one with an entry that is not the key of an agent or an ID that is an agent's
/// name under the routine CA or the CA of a delegation.
pub(super) fn describe(
    record: &Record,
    authority: Option<&Authority<'_>>,
) -> Result<Description, Refusal> {
    let Some(authority) = authority else {
        return Err(refuse(Role::Agent)(Fault::scope(
            "an agent record is signed only against a stored policy, which says which keys and names are agents, and none is stored here",
        )));
    };
    let agents = judge(record, authority).map_err(refuse(Role::Agent))?;
    let mut details = record_details(record);
    details.extend(
        record
            .add
            .iter()
            .zip(&agents)
            .enumerate()
            .map(|(position, (added, agent))| {
                let judged = Judged {
                    class: added.shape.ca().and_then(|ca| authority.class(ca)),
                    admin: false,
                };
                let text = Text::join([
                    entry::text(added, Some(&judged)),
                    Text::fixed(", for the agent "),
                    escape(agent),
                ]);
                Detail::new(Text::join([Text::fixed("add "), number(position)]), text)
            }),
    );
    let named = distinct(&agents);
    let kinds = record
        .add
        .iter()
        .map(|added| Kind::of(&added.shape))
        .collect();
    Description::new(
        reason(named.len()),
        Text::fixed("Agent revocation"),
        vec![headline(&named, &kinds)],
        None,
        details,
    )
}

/// Holds the record to the stored policy's tenant and returns the name of the agent of each entry, in order.
fn judge<'a>(record: &Record, authority: &Authority<'a>) -> Result<Vec<&'a str>, Fault> {
    authority.check_tenant(record)?;
    record
        .add
        .iter()
        .map(|entry| authority.judge_agent(entry))
        .collect()
}

/// The names in `agents`, each once, in the order that they first appear.
fn distinct<'a>(agents: &[&'a str]) -> Vec<&'a str> {
    let mut seen = HashSet::new();
    agents
        .iter()
        .copied()
        .filter(|name| seen.insert(*name))
        .collect()
}

fn reason(agents: usize) -> Text {
    Text::join([
        Text::fixed("revoke the access of "),
        counted(agents, "agent", "agents"),
    ])
}

/// The headline names the kinds that the record holds and no others, so that a record of 1 ID does not say that it takes
/// the agent's keys.
fn headline(agents: &[&str], kinds: &BTreeSet<Kind>) -> Text {
    let mut names: Vec<Text> = agents.iter().take(NAMED).map(|name| escape(name)).collect();
    if agents.len() > NAMED {
        names.push(Text::join([
            number(agents.len() - NAMED),
            Text::fixed(" more"),
        ]));
    }
    Text::join([
        Text::fixed("This revokes the "),
        sentence_list(kinds.iter().copied().map(Kind::plural).collect()),
        Text::fixed(" of the "),
        Text::fixed(if agents.len() == 1 {
            "agent "
        } else {
            "agents "
        }),
        sentence_list(names),
        Text::fixed(", which the read key signs without asking you."),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The stored policy of the corpus has 2 agents, so no record can reach the count that the headline cuts at, and the
    /// headline is tested on the names.
    #[test]
    fn the_headline_names_5_agents_and_counts_the_rest() {
        let names = ["a1", "a2", "a3", "a4", "a5", "a6", "a7"];
        let kinds = BTreeSet::from([Kind::Key, Kind::Id]);
        assert_eq!(
            headline(&names, &kinds).as_str(),
            "This revokes the keys and certificate IDs of the agents a1, a2, a3, a4, a5 and 2 more, which the read key signs without asking you."
        );
    }
}
