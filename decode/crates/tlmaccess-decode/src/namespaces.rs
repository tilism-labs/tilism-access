//! The namespace table: for each SSHSIG namespace of sshsig.md, which of this device's keys may sign in it and which
//! function describes the document.
//!
//! A namespace fixes who signs an object before the object is read, so the table is checked before any describer runs.
//! A key that never signs in a namespace is refused there, whatever the message says. This table is the 1 owner of
//! that rule for the decoder: the app's own list of the read key's namespaces becomes a copy of it.

use crate::decoded::Decoded;
use crate::enrolment::{
    agent_invite, device_invite, device_join, host_key, join_request, key_handle,
};
use crate::refusal::{Refusal, Undescribed};
use crate::request::{Context, KeyRole};
use crate::{
    closure, console, grants, key_check, keylist, policy, readauth, revocation, signin_method,
    signup, sshsig,
};

/// Describes the message of 1 namespace. It runs only after the preimage's hash has been checked against the message
/// and the key has been checked against the namespace.
pub(crate) type Describer = fn(&Context, &sshsig::Request<'_>) -> Result<Decoded, Refusal>;

struct Entry {
    namespace: &'static str,
    /// The roles of this device's keys that sign in the namespace, none for a namespace that other keys sign in.
    signers: &'static [KeyRole],
    /// `None` while no decoder describes the namespace's document, so the request is refused by name.
    describe: Option<Describer>,
}

const ADMIN: &[KeyRole] = &[KeyRole::Admin];
const READ: &[KeyRole] = &[KeyRole::Read];
const ADMIN_OR_READ: &[KeyRole] = &[KeyRole::Admin, KeyRole::Read];
const NOBODY: &[KeyRole] = &[];

const fn entry(
    namespace: &'static str,
    signers: &'static [KeyRole],
    describe: Option<Describer>,
) -> Entry {
    Entry {
        namespace,
        signers,
        describe,
    }
}

/// Every namespace of sshsig.md's table, in its order. A namespace that the table lacks is refused as unknown, and
/// the test `table_names_are_the_namespaces_of_sshsig_md` fails when sshsig.md and this table differ in either
/// direction.
///
/// `NOBODY` is for the namespaces that only other keys sign in (delegates, the narrowing key, sync keys, hosts, agents,
/// the coordinator's audit-head key, the hosted CA's keys that sign a binding, the release key) and for
/// `tlmaccess-agent-invite-approval`, which is reserved and never signed by anyone. `tlmaccess-signin-method` and
/// `tlmaccess-signup` are the admin key's alone, because signin.md forbids a read key in either ("Signing the document" and "The sign-up claims object"). `tlmaccess-device-join` is the admin key's, because
/// a new device's admin key signs its join beside the invite key, whose secret `tilism` holds from the device token
/// (pairing.md). `tlmaccess-join-request` is the admin key's, because a new device that signed in signs its request
/// with its new admin key alone (pairing.md, "The join request"). `tlmaccess-console` is the admin key's alone, because a read key signs with no prompt and signin.md
/// forbids it there, and so is `tlmaccess-closure`, which signin.md forbids a read key too ("Signing a closure").
/// `tlmaccess-read` and `tlmaccess-call` are signed by any key the policy trusts (readauth.md), and the read key signs the agent revocation (revocation.md) and the device invite, which adds no device until the owner
/// types its code and the admin keys sign the publish that adds it (pairing.md, "The device invite object").
static TABLE: &[Entry] = &[
    entry(grants::NAMESPACE, ADMIN, Some(grants::describe)),
    entry(grants::DELEGATED_NAMESPACE, NOBODY, None),
    entry(
        revocation::Role::Owner.namespace(),
        ADMIN,
        Some(revocation::describe_owner),
    ),
    entry("tlmaccess-revoke-narrowing", NOBODY, None),
    entry(
        revocation::Role::Agent.namespace(),
        READ,
        Some(revocation::describe_agent),
    ),
    entry("tlmaccess-revoke-delegated", NOBODY, None),
    entry("tlmaccess-sync", NOBODY, None),
    entry("tlmaccess-host-report", NOBODY, None),
    entry("tlmaccess-host-logins", NOBODY, None),
    entry("tlmaccess-host-claims", NOBODY, None),
    entry(host_key::NAMESPACE, ADMIN, Some(host_key::describe)),
    entry("tlmaccess-agent-request", NOBODY, None),
    entry("tlmaccess-cert-ask", NOBODY, None),
    entry(agent_invite::NAMESPACE, ADMIN, Some(agent_invite::describe)),
    entry("tlmaccess-agent-join", NOBODY, None),
    entry(join_request::NAMESPACE, ADMIN, Some(join_request::describe)),
    entry(
        device_invite::NAMESPACE,
        READ,
        Some(device_invite::describe),
    ),
    entry(device_join::NAMESPACE, ADMIN, Some(device_join::describe)),
    entry(policy::NAMESPACE, ADMIN, Some(policy::describe)),
    entry(keylist::NAMESPACE, ADMIN, Some(keylist::describe)),
    entry(key_handle::NAMESPACE, ADMIN, Some(key_handle::describe)),
    entry(
        readauth::READ_NAMESPACE,
        ADMIN_OR_READ,
        Some(readauth::describe_read),
    ),
    entry(
        readauth::CALL_NAMESPACE,
        ADMIN_OR_READ,
        Some(readauth::describe_call),
    ),
    entry(console::NAMESPACE, ADMIN, Some(console::describe)),
    entry(
        signin_method::NAMESPACE,
        ADMIN,
        Some(signin_method::describe),
    ),
    entry(signup::NAMESPACE, ADMIN, Some(signup::describe)),
    entry(closure::NAMESPACE, ADMIN, Some(closure::describe)),
    entry(key_check::NAMESPACE, ADMIN, Some(key_check::describe)),
    entry("tlmaccess-audit-head", NOBODY, None),
    entry("tlmaccess-ca-binding", NOBODY, None),
    entry("tlmaccess-release", NOBODY, None),
    entry("tlmaccess-agent-invite-approval", NOBODY, None),
];

/// The row of `namespace`, once the context's key is known to sign in it.
fn signed_here(context: &Context, namespace: &str) -> Result<&'static Entry, Refusal> {
    let entry = TABLE
        .iter()
        .find(|entry| entry.namespace == namespace)
        .ok_or_else(|| Refusal::UnknownNamespace(crate::text::Quoted::new(namespace)))?;
    if entry.signers.contains(&context.role) {
        Ok(entry)
    } else {
        Err(Refusal::NotSignedByKey {
            namespace: entry.namespace,
            role: context.role,
        })
    }
}

/// Refuses a context whose key never signs in `namespace`, for a caller that describes a document of it with a
/// describer of its own. This is the same check, in the same table, that [`describe`] makes.
///
/// # Errors
///
/// [`Refusal::UnknownNamespace`] for a namespace the table lacks, and [`Refusal::NotSignedByKey`] for 1 that the
/// context's key never signs in.
pub(crate) fn require_signer(context: &Context, namespace: &str) -> Result<(), Refusal> {
    signed_here(context, namespace).map(|_| ())
}

/// Looks `request`'s namespace up, checks that the context's key signs in it, and runs its describer.
///
/// The refusals, in order: [`Refusal::UnknownNamespace`] for a namespace the table lacks,
/// [`Refusal::NotSignedByKey`] for one that the context's key never signs in, [`Refusal::NotDescribed`] for one
/// that no describer reads yet, and then whatever the describer refuses.
pub(crate) fn describe(
    context: &Context,
    request: &sshsig::Request<'_>,
) -> Result<Decoded, Refusal> {
    let entry = signed_here(context, request.namespace)?;
    let describer = entry
        .describe
        .ok_or(Refusal::NotDescribed(Undescribed::Namespace(
            entry.namespace,
        )))?;
    describer(context, request)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// The namespaces that the table of sshsig.md lists, which is the rows of its first cell in backticks that start
    /// with the product prefix.
    fn spec_namespaces() -> BTreeSet<String> {
        let spec = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../spec/sshsig.md"
        ))
        .expect("sshsig.md");
        spec.lines()
            .filter_map(|line| line.strip_prefix("| `"))
            .filter_map(|rest| rest.split_once('`'))
            .map(|(name, _)| name)
            .filter(|name| name.starts_with("tlmaccess-"))
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn table_names_are_the_namespaces_of_sshsig_md() {
        let ours: BTreeSet<String> = TABLE
            .iter()
            .map(|entry| entry.namespace.to_owned())
            .collect();
        assert_eq!(ours.len(), TABLE.len(), "a namespace is listed twice");
        assert!(!ours.is_empty());
        assert_eq!(ours, spec_namespaces());
    }
}
