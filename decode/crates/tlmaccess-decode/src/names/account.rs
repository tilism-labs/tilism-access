//! Account names, delegation IDs, reserved names and principals (policydoc.md and bundle.md, "Grammars").

use super::host::is_host_name;
use super::{NameFault, ok_if};
use crate::certificate_rules::LOGIN_KEY_ID;

/// The longest account name, in bytes.
const MAX_ACCOUNT: usize = 32;
/// The longest local part of a principal, in bytes.
const MAX_LOCAL: usize = 41;
/// The word that a bounded line uses for the routine CA, which no delegation may be called.
pub const ROUTINE: &str = "routine";
/// What a grant's `who` is for the owner's own logins, which no agent may be called.
pub(crate) const OWNER: &str = "owner";
/// The account that is root by name.
pub const ROOT_ACCOUNT: &str = "root";
/// The account that is uid 0 on the BSDs, so a login as it is a login as root.
pub const BSD_ROOT_ACCOUNT: &str = "toor";
/// The names that no document may give an account, a group, a role, an agent, a delegation or the local part of a
/// principal. [`ROOT_ACCOUNT`] is not here, because an account may be named `root`.
const RESERVED: [&str; 8] = [
    BSD_ROOT_ACCOUNT,
    "tlmaccess-probe",
    "tilism-access",
    "_tilism-access",
    "sync",
    "shutdown",
    "halt",
    "operator",
];

/// Whether `name` is 1 to `max` bytes that start with a lower-case letter or `_` and go on with lower-case letters,
/// digits, `_` and the bytes of `extra`.
fn is_name(name: &str, max: usize, extra: &[u8]) -> bool {
    match name.as_bytes().split_first() {
        Some((first, rest)) if name.len() <= max => {
            (first.is_ascii_lowercase() || *first == b'_')
                && rest.iter().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || *byte == b'_'
                        || extra.contains(byte)
                })
        }
        _ => false,
    }
}

fn is_account_name(name: &str) -> bool {
    is_name(name, MAX_ACCOUNT, b"-")
}

/// Checks an account name, `[a-z_][a-z0-9_-]{0,31}`, which also names groups, roles, agents, admin key labels and
/// run-as users. It does not refuse a reserved name; [`check_not_reserved`] does.
///
/// # Errors
///
/// [`NameFault::AccountName`].
pub fn check_account_name(name: &str) -> Result<(), NameFault> {
    ok_if(is_account_name(name), NameFault::AccountName)
}

/// Checks an agent name, which is an account name other than `owner` and `owner-login` (policydoc.md rule 11, and the
/// `agent` field of every document in agentdoc.md).
///
/// A grant's `who` of `owner` is the owner's own logins, so an agent of that name would be one of them. An agent's
/// certificates carry its name as their key ID, and `owner-login` is the key ID of the owner's login certificate
/// (spec/signer.md), so an agent of that name would make its certificate read as the owner's login.
///
/// # Errors
///
/// [`NameFault::AccountName`] when it is not an account name, and [`NameFault::AgentName`] when it is `owner` or
/// `owner-login`.
pub fn check_agent_name(name: &str) -> Result<(), NameFault> {
    check_account_name(name)?;
    ok_if(name != OWNER && name != LOGIN_KEY_ID, NameFault::AgentName)
}

/// Checks a delegation ID as grants and policy documents hold it: an account name that does not start with `_` and is
/// not `routine`. It does not refuse a reserved name; a grants reader calls [`check_unreserved_delegation_id`]. The
/// role of a delegated revocation record has the weaker grammar of [`check_delegated_role_id`].
///
/// # Errors
///
/// [`NameFault::DelegationId`].
pub fn check_delegation_id(id: &str) -> Result<(), NameFault> {
    ok_if(
        is_delegated_role_id(id) && id != ROUTINE,
        NameFault::DelegationId,
    )
}

/// Checks the ID in the role `delegated:<id>` of a delegated revocation record: an account name that does not start
/// with `_`. It is the grammar of revocation.md:22, which Go's `ValidDelegationID` applies, so it accepts `routine`,
/// which no delegation of a document may be called.
///
/// # Errors
///
/// [`NameFault::DelegationId`].
pub(crate) fn check_delegated_role_id(id: &str) -> Result<(), NameFault> {
    ok_if(is_delegated_role_id(id), NameFault::DelegationId)
}

fn is_delegated_role_id(id: &str) -> bool {
    is_account_name(id) && !id.starts_with('_')
}

/// Checks an account name in a place of a grants document where no reserved name may stand, as Go's bundle reader
/// does (`accountName`). These are the places that bundle.md lists after the reserved names: an account name, a group,
/// a role name, an agent name, the account of a role, a run-as user, the root account, the break-glass account and the
/// account of a delegation's scope. A reader calls this check there and not [`check_account_name`] alone. The 10th
/// place, the delegation ID, has [`check_unreserved_delegation_id`].
///
/// # Errors
///
/// [`NameFault::AccountName`] when it is not an account name, and [`NameFault::ReservedName`] when it is a reserved
/// one.
pub fn check_unreserved_account_name(name: &str) -> Result<(), NameFault> {
    check_account_name(name)?;
    check_not_reserved(name)
}

/// Checks a delegation ID of a grants document, where no reserved name may stand, as Go's bundle reader does
/// (`ValidDelegation` and then `reserved`, pkg/bundle/validate.go).
///
/// # Errors
///
/// [`NameFault::DelegationId`] when it is not a delegation ID, and [`NameFault::ReservedName`] when it is a reserved
/// name.
pub fn check_unreserved_delegation_id(id: &str) -> Result<(), NameFault> {
    check_delegation_id(id)?;
    check_not_reserved(id)
}

/// Checks that `name` is none of the reserved names. A policy document applies it to the user of a host's target,
/// which is the break-glass account and is the only place that the policy holds to the reserved names. A grants
/// document applies [`check_unreserved_account_name`] and [`check_unreserved_delegation_id`].
///
/// # Errors
///
/// [`NameFault::ReservedName`].
pub fn check_not_reserved(name: &str) -> Result<(), NameFault> {
    ok_if(!is_reserved(name), NameFault::ReservedName)
}

fn is_reserved(name: &str) -> bool {
    RESERVED.contains(&name)
}

/// Checks a principal, `local@host`, split at the first `@`. The host part is a server name (see
/// [`check_server_name`](super::check_server_name)), because a revocation matches principals byte for byte and
/// `deploy@Web1` would never match `deploy@web1`. A server name's last label is not numeric, so `ops@10.0.5` is
/// refused too. The local part is 1 to 41 bytes, `[a-z_][a-z0-9_+-]*`, and is not reserved.
///
/// # Errors
///
/// [`NameFault::Principal`].
pub fn check_principal(principal: &str) -> Result<(), NameFault> {
    let valid = principal.split_once('@').is_some_and(|(local, host)| {
        is_name(local, MAX_LOCAL, b"+-") && is_host_name(host, false) && !is_reserved(local)
    });
    ok_if(valid, NameFault::Principal)
}
