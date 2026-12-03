//! [`KeyName`], the 1 owner of how a headline names a key (signer.md, "Approval headlines").

use super::{Line, Name};
use crate::key_line::KeyLine;
use crate::policy::Doc;
use crate::refusal::Refusal;

/// A key as a headline names it: by what the verified head holds it as, in fixed words, and by its fingerprint when the
/// head holds it as nothing that has a name.
///
/// The head is matched by wire form, as Go's `names.SameKey` and `need`'s admin encodings compare, so the FIDO twin of
/// a held key is another key here and shows its own fingerprint. The head's fields are checked in canonical order,
/// which decides a key that 2 fields hold, although policydoc.md's rule 2 lets no key be in 2 places. A key's comment
/// never names it, because the comment is text that whoever wrote the key line chose.
#[derive(Debug, Clone)]
pub enum KeyName<'a> {
    /// An admin key, by its `label`: "laptop's admin key".
    Admin(Name<'a>),
    /// An agent's key: "ci's key".
    Agent(Name<'a>),
    /// A key of a delegation, with its fingerprint, because a delegation holds several: "ops's key SHA256:...".
    Delegation(Name<'a>, &'a KeyLine),
    /// The `narrowing_key`.
    Narrowing,
    /// A read key, by its `device`: "laptop's read key".
    Read(Name<'a>),
    /// The `routine_ca`.
    RoutineCa,
    /// Any other key, or any key for a describer that holds no head: "the key SHA256:...".
    Other(&'a KeyLine),
}

impl<'a> KeyName<'a> {
    /// Names `key` by `head`, the verified policy head that the describer holds, or by its fingerprint with none.
    ///
    /// # Errors
    ///
    /// [`Refusal::Description`] when the head holds a name outside its grammar, which its reader refused already, so
    /// it is a bug of the caller.
    pub fn of(key: &'a KeyLine, head: Option<&'a Doc>) -> Result<Self, Refusal> {
        let Some(head) = head else {
            return Ok(Self::Other(key));
        };
        let same = |other: &KeyLine| other.wire() == key.wire();
        if let Some(admin) = head.admin_keys.iter().find(|admin| same(&admin.key)) {
            return Ok(Self::Admin(Name::account(&admin.label)?));
        }
        if let Some((agent, _)) = head.agents.members().find(|(_, agent)| same(&agent.key)) {
            return Ok(Self::Agent(Name::agent(agent)?));
        }
        let mut delegations = head.delegations.members();
        if let Some((id, _)) = delegations.find(|(_, delegation)| delegation.keys.iter().any(same))
        {
            return Ok(Self::Delegation(Name::delegation(id)?, key));
        }
        if head.narrowing_key.as_ref().is_some_and(same) {
            return Ok(Self::Narrowing);
        }
        if let Some(read) = head.read_keys.iter().find(|read| same(&read.key)) {
            return Ok(Self::Read(Name::account(&read.device)?));
        }
        if head.routine_ca.as_ref().is_some_and(same) {
            return Ok(Self::RoutineCa);
        }
        Ok(Self::Other(key))
    }

    pub(super) fn line(&self) -> Line {
        match self {
            Self::Admin(label) => Line::join([Line::name(label), Line::fixed("'s admin key")]),
            Self::Agent(agent) => Line::join([Line::name(agent), Line::fixed("'s key")]),
            Self::Delegation(id, key) => Line::join([
                Line::name(id),
                Line::fixed("'s key "),
                Line::fingerprint(key),
            ]),
            Self::Narrowing => Line::fixed("the narrowing key"),
            Self::Read(device) => Line::join([Line::name(device), Line::fixed("'s read key")]),
            Self::RoutineCa => Line::fixed("the routine CA"),
            Self::Other(key) => Line::join([Line::fixed("the key "), Line::fingerprint(key)]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{AdminKey, Agent, Entries};

    const ADMIN: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICI+OYalsDd3TYHdxzNL/0fFGVr43RSulSl7xv1WDC+L";
    const AGENT: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBex1NHjp9ltjsEeBPRJxGiThpZ87WnwuhZvcI4OFFPM";
    /// A key that no field of the head holds, with the comment that the admin key's label is.
    const STRANGER: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBmzmp5z4+Ps4DMQlDXDoTGoWHCPzRZ9YRtTJDJlEAVM laptop";

    fn key(line: &str) -> KeyLine {
        KeyLine::parse(line).expect("a key line")
    }

    /// The same Ed25519 point as `line` in `sk-ssh-ed25519@openssh.com` form with the application `ssh:`.
    fn fido_twin(line: &str) -> KeyLine {
        let wire = key(line).wire().to_vec();
        let point = wire.get(wire.len() - 32..).expect("an Ed25519 point");
        let mut twin = Vec::new();
        for field in [b"sk-ssh-ed25519@openssh.com".as_slice(), point, b"ssh:"] {
            let len = u32::try_from(field.len()).expect("a short field");
            twin.extend_from_slice(&len.to_be_bytes());
            twin.extend_from_slice(field);
        }
        KeyLine::from_wire(&twin).expect("a FIDO twin")
    }

    /// A head of 1 admin key, `laptop`, and 1 agent, `ci`.
    fn head(admin: KeyLine, agent: KeyLine) -> Doc {
        Doc {
            tenant: String::new(),
            version: 1,
            previous: None,
            expires: 0,
            admin_keys: vec![AdminKey {
                key: admin,
                label: "laptop".to_owned(),
                kind: "se".to_owned(),
            }],
            admin_threshold: 1,
            read_keys: Vec::new(),
            routine_ca: None,
            routine_ca_operator: None,
            ca_host: None,
            narrowing_key: None,
            sync_keys: Vec::new(),
            routine_sync_hours: None,
            break_glass: Vec::new(),
            revoked_host_keys: Vec::new(),
            hosts: Entries(Vec::new()),
            agents: Entries(vec![(
                "ci".to_owned(),
                Agent {
                    key: agent,
                    from: None,
                },
            )]),
            roles: Entries(Vec::new()),
            grants: Vec::new(),
            delegations: Entries(Vec::new()),
            services: None,
        }
    }

    #[test]
    fn a_key_is_named_only_by_what_the_head_holds_it_as_by_wire_form() {
        let (admin, agent, stranger) = (key(ADMIN), key(AGENT), key(STRANGER));
        let twin = fido_twin(ADMIN);
        let doc = head(admin.clone(), agent.clone());
        let fingerprint = |key: &KeyLine| format!("the key {}", key.fingerprint());
        let rows = [
            (
                "an admin key",
                &admin,
                Some(&doc),
                "laptop's admin key".to_owned(),
            ),
            ("an agent's key", &agent, Some(&doc), "ci's key".to_owned()),
            (
                "a key whose comment is a label",
                &stranger,
                Some(&doc),
                fingerprint(&stranger),
            ),
            (
                "the FIDO twin of an admin key",
                &twin,
                Some(&doc),
                fingerprint(&twin),
            ),
            (
                "an admin key with no head",
                &admin,
                None,
                fingerprint(&admin),
            ),
        ];
        for (name, key, head, want) in rows {
            let named = KeyName::of(key, head).expect("a head of checked names");
            assert_eq!(Line::key(&named).as_str(), want, "{name}");
        }
    }
}
