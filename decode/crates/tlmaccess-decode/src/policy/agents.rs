//! Rule 11 of policydoc.md, "Rules a document satisfies on its own".

use super::document::Doc;
use crate::document::Fault;
use crate::names::{check_agent_name, check_from_list};

/// Rule 11. Each agent name is an account name other than `owner` and `owner-login`, and a `from` is a from list.
pub(super) fn check(doc: &Doc) -> Result<(), Fault> {
    for (name, agent) in doc.agents.members() {
        check_agent_name(name).map_err(|fault| Fault::name("an agent's name", fault))?;
        if let Some(from) = &agent.from {
            check_from_list(from).map_err(|fault| Fault::name("an agent's from list", fault))?;
        }
    }
    Ok(())
}
