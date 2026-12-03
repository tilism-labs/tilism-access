//! [`Name`], a decoded value that passed its grammar, which is the only value of a document that a headline holds.

use crate::names::{
    NameFault, check_account_name, check_address, check_agent_name, check_delegation_id,
    check_from_list, check_hash, check_host_name, check_line_from, check_principal,
    check_server_name, check_sudo_command, check_target,
};
use crate::refusal::{Field, Refusal, TextFault};

/// A value of a field whose grammar is in `policydoc.md`'s or `bundle.md`'s "Grammars", other than Printable text and
/// the command grammars, that passed that grammar here (signer.md, "Approval headlines").
///
/// Each constructor calls exactly 1 checker of [`crate::names`], so a `Name` holds only a value that its checker
/// accepted, whatever the reader of its document did before. A reader that already held the value to the same grammar
/// pays a second scan, which keeps the rule in 1 place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Name<'a>(&'a str);

/// Each constructor's `# Errors`: [`Refusal::Description`] for the headline, with the fault of the grammar, for a value
/// outside it. A describer that passes one has a bug, and the request is refused rather than shown.
impl<'a> Name<'a> {
    fn checked(value: &'a str, check: fn(&str) -> Result<(), NameFault>) -> Result<Self, Refusal> {
        check(value).map_err(|fault| Refusal::Description {
            field: Field::Headline,
            fault: TextFault::Grammar(fault),
        })?;
        Ok(Self(value))
    }

    /// An account name, such as a run-as user, a role, an admin key's `label` or a read key's `device`.
    ///
    /// # Errors
    ///
    /// See the `impl`.
    pub fn account(value: &'a str) -> Result<Self, Refusal> {
        Self::checked(value, check_account_name)
    }

    /// An agent's name.
    ///
    /// # Errors
    ///
    /// See the `impl`.
    pub fn agent(value: &'a str) -> Result<Self, Refusal> {
        Self::checked(value, check_agent_name)
    }

    /// A delegation ID.
    ///
    /// # Errors
    ///
    /// See the `impl`.
    pub fn delegation(value: &'a str) -> Result<Self, Refusal> {
        Self::checked(value, check_delegation_id)
    }

    /// A host name, which may hold upper case.
    ///
    /// # Errors
    ///
    /// See the `impl`.
    pub fn host(value: &'a str) -> Result<Self, Refusal> {
        Self::checked(value, check_host_name)
    }

    /// A server name, which is also the grammar of a tag and of a host's `names`.
    ///
    /// # Errors
    ///
    /// See the `impl`.
    pub fn server(value: &'a str) -> Result<Self, Refusal> {
        Self::checked(value, check_server_name)
    }

    /// An ssh target, `user@host`.
    ///
    /// # Errors
    ///
    /// See the `impl`.
    pub fn target(value: &'a str) -> Result<Self, Refusal> {
        Self::checked(value, check_target)
    }

    /// A principal, `user@server`.
    ///
    /// # Errors
    ///
    /// See the `impl`.
    pub fn principal(value: &'a str) -> Result<Self, Refusal> {
        Self::checked(value, check_principal)
    }

    /// An address in its 1 spelling.
    ///
    /// # Errors
    ///
    /// See the `impl`.
    pub fn address(value: &'a str) -> Result<Self, Refusal> {
        Self::checked(value, check_address)
    }

    /// A From list. A describer names a prefix of length 0 in it as "any address" (signer.md, "Approval headlines").
    ///
    /// # Errors
    ///
    /// See the `impl`.
    pub fn from_list(value: &'a str) -> Result<Self, Refusal> {
        Self::checked(value, check_from_list)
    }

    /// The `from` of a bounded line.
    ///
    /// # Errors
    ///
    /// See the `impl`.
    pub fn line_from(value: &'a str) -> Result<Self, Refusal> {
        Self::checked(value, check_line_from)
    }

    /// A sudo command, which signer.md lets a headline hold, unlike a forced command.
    ///
    /// # Errors
    ///
    /// See the `impl`.
    pub fn sudo_command(value: &'a str) -> Result<Self, Refusal> {
        Self::checked(value, check_sudo_command)
    }

    /// A hash, which only `forget-first-publish`'s headline holds, of the helper's own baseline (signer.md,
    /// "Approval headlines").
    ///
    /// # Errors
    ///
    /// See the `impl`.
    pub fn hash(value: &'a str) -> Result<Self, Refusal> {
        Self::checked(value, check_hash)
    }

    /// The value as its document wrote it.
    #[must_use]
    pub fn as_str(&self) -> &'a str {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_refuses_a_value_outside_the_grammar_of_its_constructor() {
        type Make = fn(&'static str) -> Result<Name<'static>, Refusal>;
        let rows: [(&str, Make, &str, NameFault); 12] = [
            ("account", Name::account, "Root", NameFault::AccountName),
            ("agent", Name::agent, "owner", NameFault::AgentName),
            (
                "delegation",
                Name::delegation,
                "routine",
                NameFault::DelegationId,
            ),
            ("host", Name::host, "-o", NameFault::HostName),
            ("tag", Name::server, "a b", NameFault::ServerName),
            ("target", Name::target, "deploy", NameFault::Target),
            ("principal", Name::principal, "deploy", NameFault::Principal),
            ("address", Name::address, "010.0.0.1", NameFault::Address),
            (
                "from list",
                Name::from_list,
                "10.0.0.1 ",
                NameFault::FromList,
            ),
            ("line from", Name::line_from, "any", NameFault::LineFrom),
            (
                "sudo command",
                Name::sudo_command,
                "",
                NameFault::SudoCommand,
            ),
            ("hash", Name::hash, "sha256:AB", NameFault::Hash),
        ];
        for (name, make, value, fault) in rows {
            assert_eq!(
                make(value),
                Err(Refusal::Description {
                    field: Field::Headline,
                    fault: TextFault::Grammar(fault),
                }),
                "{name}"
            );
        }
        assert_eq!(
            Name::principal("deploy@srv1").map(|name| name.as_str()),
            Ok("deploy@srv1")
        );
    }
}
