//! The owner's login principals of a policy (policydoc.md, "The owner's login principals"): the logins that the
//! owner's grants give, which the owner's login certificate names and nothing else.

use std::collections::BTreeSet;

use super::document::{Doc, GrantKind};
use super::targets::Target;
use crate::document::CERT_KIND;
use crate::names::{ROOT_ACCOUNT, ROUTINE};

/// What signs a certificate for 1 login that the owner's compile puts in a server's grants document (bundle.md, "The
/// account object"), and the bounded line's terms when it is one. Every such login's principal is `<account>@<server>`,
/// so the account and the server name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Signed<'a> {
    /// An admin principal, which an owner grant and an approval grant give.
    Admin,
    /// A routine principal, which a routine grant gives when it forces no command and its agent has no `from`.
    Routine,
    /// A bounded line under `ca`, the routine CA's or a delegation's ID.
    Bounded {
        ca: &'a str,
        command: Option<&'a str>,
        from: Option<&'a str>,
    },
}

impl Doc {
    /// The logins that the owner's compile of this policy gives on `server`, as (account, [`Signed`]) pairs, by the
    /// grants that cover it and by the delegations that may sign certificates there, so that a describer can tell a
    /// login of a grants document that the policy gives from one that it does not (signer.md, "Approval headlines"). A
    /// login as `root` on a server whose `root_account` bars it is left out, so a document that holds one reads as
    /// giving more than the policy, and a `server` that the document does not have gives none.
    pub(crate) fn compiled_logins(&self, server: &str) -> BTreeSet<(&str, Signed<'_>)> {
        let Some(host) = self.hosts.get(server) else {
            return BTreeSet::new();
        };
        let mut logins = BTreeSet::new();
        for grant in self
            .grants
            .iter()
            .filter(|grant| Target::of(&grant.on).covers(server, host))
        {
            match grant.kind() {
                GrantKind::Owner | GrantKind::Approval => {
                    logins.insert((grant.as_name.as_str(), Signed::Admin));
                }
                GrantKind::Routine => {
                    let Some(role) = self.role_on(host, &grant.as_name) else {
                        continue;
                    };
                    let from = self
                        .agents
                        .get(&grant.who)
                        .and_then(|agent| agent.from.as_deref());
                    let command = grant.command.as_deref();
                    let signed = if command.is_none() && from.is_none() {
                        Signed::Routine
                    } else {
                        Signed::Bounded {
                            ca: ROUTINE,
                            command,
                            from,
                        }
                    };
                    logins.insert((role.account.as_str(), signed));
                }
                GrantKind::Envelope => {
                    for command in &grant.commands {
                        logins.insert((
                            ROOT_ACCOUNT,
                            Signed::Bounded {
                                ca: ROUTINE,
                                command: Some(command),
                                from: None,
                            },
                        ));
                    }
                }
            }
        }
        for (id, delegation) in self.delegations.members() {
            let scope = &delegation.scope;
            let signs_here = scope.kinds.iter().any(|kind| kind == CERT_KIND)
                && scope
                    .hosts
                    .iter()
                    .any(|on| Target::of(on).covers(server, host));
            if !signs_here {
                continue;
            }
            let commands: Vec<Option<&str>> = if scope.commands.is_empty() {
                vec![None]
            } else {
                scope
                    .commands
                    .iter()
                    .map(|command| Some(command.as_str()))
                    .collect()
            };
            for account in &scope.accounts {
                for command in &commands {
                    logins.insert((
                        account.as_str(),
                        Signed::Bounded {
                            ca: id,
                            command: *command,
                            from: None,
                        },
                    ));
                }
            }
        }
        logins.retain(|(account, _)| !host.bars_login_as(account));
        logins
    }

    /// The owner's logins as (account, server) pairs: for each grant of the owner, its `as` on every server that its
    /// `on` covers. A server with a `root_account` gives no login as `root`, because root cannot log in there, and the
    /// owner's root access on it is the login as the `root_account`, which a grant with that account as its `as` gives.
    pub(crate) fn owner_logins(&self) -> BTreeSet<(&str, &str)> {
        let mut logins = BTreeSet::new();
        for grant in self
            .grants
            .iter()
            .filter(|grant| grant.kind() == GrantKind::Owner)
        {
            let target = Target::of(&grant.on);
            for (server, host) in self.hosts.members() {
                if !host.bars_login_as(&grant.as_name) && target.covers(server, host) {
                    logins.insert((grant.as_name.as_str(), server));
                }
            }
        }
        logins
    }

    /// The logins of the agents on `server` as (account, agent) pairs, which are those that [`Doc::agent_covered`] holds
    /// for an account that a grant of the agent names, except as `root` on a server whose `root_account` bars it, as it
    /// does for the owner. A `server` that the document does not have gives none.
    pub(crate) fn agent_logins(&self, server: &str) -> BTreeSet<(&str, &str)> {
        let Some(host) = self.hosts.get(server) else {
            return BTreeSet::new();
        };
        self.grants
            .iter()
            .flat_map(|grant| {
                // A routine grant's `as` names a role and the other kinds' name an account, so the grant offers both and
                // the lookup keeps the ones that it gives.
                let role_account = self
                    .role_on(host, &grant.as_name)
                    .map(|role| role.account.as_str());
                [Some(grant.as_name.as_str()), role_account]
                    .into_iter()
                    .flatten()
                    .map(move |account| (account, grant.who.as_str()))
            })
            .filter(|&(account, agent)| {
                !host.bars_login_as(account) && self.agent_covered(server, host, agent, account)
            })
            .collect()
    }

    /// The principals of the owner's login certificate, `account@server` for each of [`Doc::owner_logins`], as a set
    /// (policydoc.md, "The owner's login principals").
    pub(crate) fn owner_login_principals(&self) -> BTreeSet<String> {
        self.owner_logins()
            .into_iter()
            .map(|(account, server)| format!("{account}@{server}"))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use crate::policy::{NAMESPACE, Policy};

    fn principals(grants: &str) -> BTreeSet<String> {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../testvectors/policydoc/msg/policy-accept-base.json"
        );
        let text = std::fs::read_to_string(path).expect("the corpus policy");
        let from = r#""grants":[{"as":"deploy","on":"*","who":"owner"},"#;
        assert!(text.contains(from), "the corpus policy has the owner grant");
        let text = text.replacen(from, &format!(r#""grants":[{grants}"#), 1);
        Policy::parse(NAMESPACE, text.as_bytes())
            .expect("a policy that the reader accepts")
            .doc()
            .owner_login_principals()
    }

    #[test]
    fn the_owner_has_no_login_as_root_on_a_server_with_a_root_account() {
        let own = r#"{"as":"deploy","on":"*","who":"owner"},"#;
        let root = r#"{"as":"root","on":"*","who":"owner"},"#;
        let want = |names: &[&str]| -> BTreeSet<String> {
            names.iter().map(|name| (*name).to_owned()).collect()
        };
        assert_eq!(principals(own), want(&["deploy@s1", "deploy@s2"]));
        // s2 has a root account, so root logs in there as that account, which no grant here names.
        assert_eq!(
            principals(&format!("{own}{root}")),
            want(&["deploy@s1", "deploy@s2", "root@s1"])
        );
    }
}
