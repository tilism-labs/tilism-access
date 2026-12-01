//! Check 5 of signer.md, "The dropped keys' records": the pair of the agents whose keys a change removes, the port of
//! `pkg/bundle`'s `checkAgentsPair` (carryagents.go).

use std::collections::{BTreeSet, HashMap, HashSet};

use super::check::owned_by;
use super::{CarryFault, CarryInput, CarryServer};
use crate::names::RevocationScope;
use crate::revocation::{Record, Shape};
use crate::{KeyIdentity, KeyLine, grants};

/// What the bundles of a request list together, because a thing that no bundle lists is one that none of them lists.
struct Listed<'a> {
    /// The names of their agents.
    agents: HashSet<&'a str>,
    /// The identity of every key of theirs (revocation.md, "The set of things revoked"), which a key and its FIDO twin
    /// share.
    secrets: HashSet<&'a KeyIdentity>,
}

/// Holds `pair`, the last pair of a request that fails check 4, to check 5: the record that revokes the keys of the
/// agents whose keys the change removes, which `tilism key revoke` posts right after the publish lands. `pair` is an
/// owner record of the tenant and of tenant scope that holds no retire and only key entries. Each entry is on the key
/// that the baseline gives an agent that a base lists, no key field of the policy holds a key with that key's identity,
/// and every server of next carries a bundle that lists neither an agent of that name nor a key with that identity.
///
/// An entry is held to the baseline's key of the agent and a base is read for the agent's name alone, because a base
/// can be an older grants document of its server, in which the agent of that name holds a key that the owner has
/// since put to another use. The policy is judged apart from the bundles because a key that the policy keeps may reach
/// no server, and the bundles then list nothing of it, while the pair would still end it.
///
/// Returns the names of the agents that the entries are on, in name order, which the approval names.
///
/// # Errors
///
/// What `pair` breaks of check 4's first rules, and [`CarryFault::Invalid`] for any rule of check 5 that it breaks.
pub(super) fn check_agents<'a>(
    input: &CarryInput<'a>,
    pair: &Record,
) -> Result<Vec<&'a str>, CarryFault> {
    owned_by(input.change.tenant, pair)?;
    if pair.scope != RevocationScope::Tenant {
        return Err(CarryFault::Invalid(
            "a pair of agents that is not of tenant scope",
        ));
    }
    if !pair.retire.is_empty() {
        return Err(CarryFault::Invalid("a pair of agents that holds a retire"));
    }
    let keys: Vec<&KeyLine> = pair
        .add
        .iter()
        .filter_map(|entry| match &entry.shape {
            Shape::Key(key) => Some(key),
            _ => None,
        })
        .collect();
    if keys.len() != pair.add.len() {
        return Err(CarryFault::Invalid(
            "a pair of agents with an entry that is no key entry",
        ));
    }
    let listed = listed_by_bundles(&input.servers)?;
    // A policy holds no key twice ("Rules a document satisfies on its own", rule 2), so each key has 1 agent.
    let baseline: HashMap<&[u8], &str> = input
        .change
        .head
        .agents
        .members()
        .map(|(name, agent)| (agent.key.wire(), name))
        .collect();
    let named = named_by_bases(&input.servers);
    let in_policy: HashSet<&KeyIdentity> =
        input.change.next.keys().map(KeyLine::identity).collect();
    let mut ended = BTreeSet::new();
    for key in keys {
        let Some(&agent) = baseline.get(key.wire()) else {
            return Err(CarryFault::Invalid(
                "a pair of agents with an entry on no key of an agent of the baseline",
            ));
        };
        if !named.contains(agent) {
            return Err(CarryFault::Invalid(
                "a pair of agents with an entry on the key of an agent that no base lists",
            ));
        }
        if in_policy.contains(key.identity()) {
            return Err(CarryFault::Invalid(
                "a pair of agents with an entry on a key whose secret a key field of the policy holds",
            ));
        }
        if listed.agents.contains(agent) {
            return Err(CarryFault::Invalid(
                "a pair of agents with an entry on the key of an agent that a bundle still lists",
            ));
        }
        if listed.secrets.contains(key.identity()) {
            return Err(CarryFault::Invalid(
                "a pair of agents with an entry on a key whose secret a bundle still lists",
            ));
        }
        ended.insert(agent);
    }
    Ok(ended.into_iter().collect())
}

/// The names of the agents that any base of `servers` lists, under whatever keys.
fn named_by_bases<'a>(servers: &[CarryServer<'a>]) -> HashSet<&'a str> {
    servers
        .iter()
        .filter_map(|server| server.head)
        .flat_map(|base| base.agents.members().map(|(name, _)| name))
        .collect()
}

/// What the bundles of the request list. A server of next that the request carries no bundle for is refused, because
/// its base would then stand for what the policy says of it.
fn listed_by_bundles<'a>(servers: &[CarryServer<'a>]) -> Result<Listed<'a>, CarryFault> {
    let mut listed = Listed {
        agents: HashSet::new(),
        secrets: HashSet::new(),
    };
    for server in servers.iter().filter(|server| server.in_next) {
        let Some(bundle) = server.next.filter(|_| server.bundled) else {
            return Err(CarryFault::Invalid(
                "a pair of agents for a policy with a server that the request carries no bundle for",
            ));
        };
        listed
            .agents
            .extend(bundle.agents.members().map(|(name, _)| name));
        listed
            .secrets
            .extend(keys_of(bundle).map(KeyLine::identity));
    }
    Ok(listed)
}

/// Every key of `doc`, in any role: the keys that "The set of things revoked" matches by secret.
fn keys_of(doc: &grants::Doc) -> impl Iterator<Item = &KeyLine> {
    let lists = [
        &doc.admin_keys,
        &doc.read_keys,
        &doc.sync_keys,
        &doc.break_glass,
    ];
    let agents = doc.agents.members().flat_map(|(_, agent)| &agent.keys);
    let delegations = doc
        .delegations
        .members()
        .flat_map(|(_, delegation)| &delegation.keys);
    lists
        .into_iter()
        .flatten()
        .chain(&doc.routine_ca)
        .chain(&doc.narrowing_key)
        .chain(agents)
        .chain(delegations)
}
