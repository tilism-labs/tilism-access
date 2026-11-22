//! The agents of a grants document: the keys that each of the owner's agents signs in with.

use super::report::{Kind, Report};
use crate::change::{
    Delta, Shown, by_name, identities, name_keys_by_name, push_named, which_differ,
};
use crate::grants::{Agent, Doc};
use crate::show::{fields, joined, key};
use crate::text::Text;

/// What the change sentence calls an agent's key.
const KEY_LABEL: &str = "agent key";

/// Writes a row for each agent that is added, removed, or has other keys, and names each key that joins or leaves an
/// agent, since an agent's key signs in as the agent.
pub(super) fn compare(report: &mut Report, old: &Doc, new: &Doc) {
    let (old, new) = (by_name(&old.agents), by_name(&new.agents));
    name_keys_by_name(report, Kind::Agents, KEY_LABEL, &old, &new, |agent| {
        agent.keys.as_slice()
    });
    push_named(report, Kind::Agents, "agent", Delta::between(&old, &new));
}

impl Shown for Agent {
    fn show(&self) -> Text {
        fields([("keys", joined(", ", self.keys.iter().map(key)))])
    }

    fn differing(&self, old: &Self) -> Vec<&'static str> {
        let Self { keys } = self;
        which_differ([("keys", identities(keys) != identities(&old.keys))])
    }
}
