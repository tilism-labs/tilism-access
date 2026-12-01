//! The device invite (pairing.md, "The device invite object"): the owner's statement that the holder of a device token
//! may bring 1 new owner device to the coordinator. It is agentdoc.md's invite with `label` in place of `agent`.
//!
//! The inviting device's read key signs it, with no prompt, because the invite adds nothing until the owner types the
//! new device's code and the admin keys sign the publish that adds it (pairing.md, "The device invite object"). So no
//! window shows the description, and the rules below are the decoder's whole check before the signature.
//!
//! Unlike the agent invite, it is held to the policy that this device holds. pairing.md has the inviting device refuse,
//! before it signs, a `label` that an admin key of its verified head has and a head that holds 16 admin keys, and that
//! head is the version that the device token names, which the new device anchors on.

use super::invite::{COMMITS, Invite, LIMITS, NameRule, commits_detail};
use crate::canonical::{Field, Schema};
use crate::decoded::Decoded;
use crate::description::{Description, Detail};
use crate::document::{Document, MAX_KEYS, decoded};
use crate::names::check_account_name;
use crate::policy::{Doc, Stored};
use crate::refusal::Refusal;
use crate::request::Context;
use crate::show;
use crate::sshsig::Request;
use crate::text::{Text, escape};
use crate::utc::{self, moment};

pub(crate) const NAMESPACE: &str = "tlmaccess-device-invite";

/// The fields in UTF-16 order, as pairing.md lists them.
pub(super) static FIELDS: [Field; 7] = [
    Field::required("commits", COMMITS),
    Field::required("expires", Schema::Uint),
    Field::required("invite_id", Schema::Str),
    Field::required("invite_key", Schema::Str),
    Field::required("label", Schema::Str),
    Field::required("tenant", Schema::Str),
    Field::required("ts", Schema::Uint),
];

const LABEL: NameRule = NameRule {
    field: "label",
    check: check_account_name,
    why: "the label is not an account name",
};

/// Describes a device invite by the label of the device that it admits, the policy version that it is made against and
/// the devices that it says its seal goes to. The headline says when the invite starts and ends, as the agent invite's does. The
/// label is in the reason, which a label of 32 bytes and a life keep within its cap. No window shows it, because the
/// read key signs with no prompt, and it is made all the same because every [`Decoded`] holds 1, as each of the read
/// key's tokens does.
///
/// # Errors
///
/// Every refusal of the agent invite's rules with `label` in place of `agent`, the refusals of `commits`, and
/// [`Refusal::DeviceInviteNoPolicy`] for a machine that holds no policy. Against the stored policy, a tenant that is not
/// its tenant, a label that an admin key of it has, and a policy with 16 admin keys are refused, each with a sentence
/// that says which.
pub(crate) fn describe(context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    let document = Document::read(NAMESPACE, request.message, &LIMITS, &FIELDS)?;
    let invite = Invite::read(&document, &LABEL)?;
    let commits = commits_detail(&document)?;
    let head = context
        .policy
        .as_ref()
        .ok_or(Refusal::DeviceInviteNoPolicy)?;
    let stored = Stored::open(head)?;
    hold_to_policy(&document, &invite, stored.doc())?;

    let label = escape(invite.name);
    let version = show::number(stored.doc().version);
    let description = Description::new(
        Text::join([
            Text::fixed("invite a new device "),
            label.clone(),
            Text::fixed(" (valid for "),
            escape(&utc::duration(invite.life)),
            Text::fixed(")"),
        ]),
        Text::fixed("Device invite"),
        vec![Text::join([
            Text::fixed("Invite a new device "),
            label.clone(),
            Text::fixed(
                ": whoever holds the device token can bring 1 new owner device to the coordinator from ",
            ),
            moment(invite.signed_at),
            Text::fixed(" until "),
            moment(invite.expires),
            Text::fixed(", against policy version "),
            version.clone(),
            Text::fixed(
                ", which this device holds, and the device is added only once you type its code on a device that can approve it and apply a policy that adds its keys.",
            ),
        ])],
        None,
        [
            Detail::labelled("label", label),
            Detail::labelled("policy version", version),
            commits,
        ]
        .into_iter()
        .chain(invite.details())
        .collect(),
    )?;
    Ok(decoded(NAMESPACE, request, description))
}

/// The checks of the inviting device against its verified head, here the policy that this device holds (pairing.md,
/// "The device invite object"). The invite's tenant is the policy's, so that its version is the head of the invite's
/// tenant. The read keys need no count of their own, because each read key's device is the label of an admin key and
/// no device has 2 (policydoc.md rule 3).
fn hold_to_policy(document: &Document, invite: &Invite<'_>, policy: &Doc) -> Result<(), Refusal> {
    if invite.tenant != policy.tenant {
        return Err(
            document.refuse("the tenant is not the tenant of the policy that this device holds")
        );
    }
    if policy.admin_keys.iter().any(|key| key.label == invite.name) {
        return Err(document.refuse(
            "the label is the label of an admin key of the policy that this device holds, so the owner already has a device of that name",
        ));
    }
    if policy.admin_keys.len() >= MAX_KEYS {
        return Err(document.refuse(
            "the policy that this device holds has 16 admin keys, the most that a policy holds",
        ));
    }
    Ok(())
}
