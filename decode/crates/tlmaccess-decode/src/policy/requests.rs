//! The lookups of policydoc.md that say what an agent's grants let it log in as: "What a request for access may get"
//! and "Which accounts the routine CA may issue for". Each asks about 1 agent, 1 server and 1 account, for any command,
//! because a login line names no command.

use super::document::{Doc, Grant, GrantKind, Host};
use super::targets::Target;

impl Doc {
    /// Whether `agent` can log in to `server`, whose host object is `host`, as `account`: a request for it gets an answer
    /// from an approval grant or a routine grant, or the routine CA may issue for it under an envelope grant. The
    /// request lookup hides a routine grant behind an approval grant of the same account, and since either gives the
    /// login, the hiding changes no answer here.
    pub(crate) fn agent_covered(
        &self,
        server: &str,
        host: &Host,
        agent: &str,
        account: &str,
    ) -> bool {
        self.considered(server, host, agent)
            .any(|grant| self.gives(host, grant, account))
    }

    /// The grants of `agent` that cover `server` by "Which servers a target covers".
    fn considered<'a>(
        &'a self,
        server: &'a str,
        host: &'a Host,
        agent: &'a str,
    ) -> impl Iterator<Item = &'a Grant> {
        self.grants
            .iter()
            .filter(move |grant| grant.who == agent && Target::of(&grant.on).covers(server, host))
    }

    /// Whether `grant`, which covers a server that has `host`, lets its agent log in as `account` by either lookup. The
    /// owner's grants never do, because a request by `owner` is covered by no grant.
    fn gives(&self, host: &Host, grant: &Grant, account: &str) -> bool {
        match grant.kind() {
            GrantKind::Approval => grant.as_name == account,
            GrantKind::Routine => self
                .role_on(host, &grant.as_name)
                .is_some_and(|role| role.account == account),
            // A reader holds an envelope grant to at least 1 command, so some command is allowed. Root can't log in on
            // a server that has a `root_account`, so a certificate for it there would open no line.
            GrantKind::Envelope => grant.as_name == account && host.root_account.is_none(),
            GrantKind::Owner => false,
        }
    }
}
