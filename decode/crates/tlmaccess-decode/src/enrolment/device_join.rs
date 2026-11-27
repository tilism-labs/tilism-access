//! The device join (pairing.md, "The device join object"): what a new owner device sends to bring its keys to an open
//! device invite. The invite key signs it with the secret of the device token, which `tilism` holds, and the new admin
//! key `key` signs it to show that the device holds that key, so the helper's key is `key` and nothing else.
//!
//! The join carries no label, because the invite's `label` names the device, so the describer cannot show one.

use crate::canonical::{Field, Limits, Schema};
use crate::decoded::Decoded;
use crate::description::{Description, Detail};
use crate::document::{ADMIN_KINDS, Document, READ_KEY_TYPES, RECOVERY_KIND, decoded};
use crate::key_line::KeyLine;
use crate::names::{check_hex16, check_tenant_uuid};
use crate::refusal::{JoinFault, Refusal};
use crate::request::{Context, SealRule};
use crate::seal_key::SealKey;
use crate::sshsig::Request;
use crate::text::{Quoted, Text, escape};
use crate::utc::moment;

pub(crate) const NAMESPACE: &str = "tlmaccess-device-join";

/// The words that start the helper's stderr when it refuses a join for what this device holds (signer.md, "Answers").
const REFUSAL: &str = "refusing to sign this join";

/// The fields in UTF-16 order, as pairing.md lists them.
pub(super) static FIELDS: [Field; 7] = [
    Field::required("invite_id", Schema::Str),
    Field::required("key", Schema::Str),
    Field::required("kind", Schema::Str),
    Field::required("read_key", Schema::Str),
    Field::optional("seal_key", Schema::Str),
    Field::required("tenant", Schema::Str),
    Field::required("ts", Schema::Uint),
];

/// 2,048 bytes (pairing.md). A string is at most the 1,024 bytes of a key line as written, which `key` fills in the
/// largest legal join. The memory bound is about 2.4 times the 1,740 bytes that the largest legal join costs, and
/// `tests/device_enrolment.rs` decodes that join.
const LIMITS: Limits = Limits {
    max_bytes: 2 << 10,
    max_depth: 1,
    max_key: 9,
    max_string: 1024,
    max_entries: 7,
    max_values: 8,
    max_held: 4 << 10,
};

/// A join whose fields have passed pairing.md's rules of the fields.
struct Join<'a> {
    tenant: &'a str,
    invite_id: &'a str,
    key: KeyLine,
    kind: &'a str,
    read_key: KeyLine,
    seal_key: Option<SealKey>,
    signed_at: u64,
}

impl<'a> Join<'a> {
    /// Reads the fields of `document` and holds each to its rule, and `key` to the key of `context`.
    fn read(document: &'a Document, context: &Context) -> Result<Self, Refusal> {
        let tenant = document.name(
            "tenant",
            check_tenant_uuid,
            "the tenant is not a UUID in its 1 spelling",
        )?;
        let invite_id = document.name(
            "invite_id",
            check_hex16,
            "the invite_id is not 32 lower-case hexadecimal digits",
        )?;
        let key = bare_key(
            document,
            "key",
            "the key is not exactly 1 public key in its 1 spelling, with no comment",
        )?;
        if key.wire() != context.key.wire() {
            return Err(document.refuse(
                "the key is not this device's admin key, which is the key that signs the join",
            ));
        }
        // A recovery key stays off every device and alone can set the whole admin set (policydoc.md, "Recovery keys"), so
        // a device that joins can't make itself one.
        let kind = document.string("kind")?;
        if kind == RECOVERY_KIND || !ADMIN_KINDS.contains(&kind) {
            return Err(document.refuse("the kind is not se, sk, software or device"));
        }
        let read_key = bare_key(
            document,
            "read_key",
            "the read_key is not exactly 1 public key in its 1 spelling, with no comment",
        )?;
        if !READ_KEY_TYPES.contains(&read_key.key_type()) {
            return Err(
                document.refuse("the read_key is not an ssh-ed25519 or ecdsa-sha2-nistp256 key")
            );
        }
        // The approver holds the device to policydoc.md's rule 2, under which no key is in 2 places, the 2 keys of the
        // join included (pairing.md, "The approver's steps", step 5), so a join that breaks it can never be approved.
        if read_key.wire() == key.wire() {
            return Err(
                document.refuse("the read_key is the key, and a policy holds no key in 2 places")
            );
        }
        let seal_key = Some(document.string("seal_key")?)
            .filter(|text| !text.is_empty())
            .map(|text| {
                SealKey::parse(text).map_err(|_| {
                    document.refuse("the seal_key is not a P-256 point in its 1 spelling")
                })
            })
            .transpose()?;
        Ok(Self {
            tenant,
            invite_id,
            key,
            kind,
            read_key,
            seal_key,
            signed_at: document.uint("ts")?,
        })
    }
}

/// Describes a join by the tenant that the device joins, the invite that it answers and the fingerprints of the keys
/// that it brings. The tenant is in the reason, because a join is the 1 document that a new device signs before it
/// holds any policy, so the tenant is what tells it where its keys go.
///
/// # Errors
///
/// The refusals of pairing.md's rules of the fields, each with a sentence that says which, a `key` that is not this
/// call's key, because a signature by any other key is not the join's, and a `read_key` that is the `key`. A
/// [`Refusal::Batch`] with signer.md's `refusing to sign this join` and a [`JoinFault`] for a device that holds a
/// baseline, for a join of another tenant than the anchor's ([`Context::with_anchor`]), and for a `seal_key` that is
/// not the helper's `seal-pub` answer ([`Context::with_seal_pub`]), an absent one included.
pub(crate) fn describe(context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    let document = Document::read(NAMESPACE, request.message, &LIMITS, &FIELDS)?;
    let join = Join::read(&document, context)?;
    hold_to_state(context, &join).map_err(|fault| Refusal::Batch {
        answer: REFUSAL,
        cause: Box::new(Refusal::DeviceJoin(fault)),
    })?;
    let tenant = escape(join.tenant);
    // A device with no seal key approves as any owner device does and makes and approves no invite of either kind
    // (pairing.md), which the owner learns here, before the keys are sent.
    let (keys, seal) = match &join.seal_key {
        Some(seal_key) => (
            "this device's admin key, its read key and its seal key go",
            escape(&seal_key.fingerprint()),
        ),
        None => (
            "this device's admin key and its read key go",
            Text::fixed("none, so this device will make and approve no invite"),
        ),
    };
    let description = Description::new(
        Text::join([
            Text::fixed("join tenant "),
            tenant.clone(),
            Text::fixed(" as a new device"),
        ]),
        Text::fixed("Device join"),
        vec![Text::join([
            Text::fixed("Join "),
            tenant.clone(),
            Text::fixed(" as a new device: "),
            Text::fixed(keys),
            Text::fixed(" to the coordinator for invite "),
            escape(join.invite_id),
            Text::fixed(
                ", and they enter the policy only once you type the code that this device shows on the device that approves it and that device adds them under the invite's label.",
            ),
        ])],
        None,
        vec![
            Detail::labelled("tenant", tenant),
            Detail::labelled("invite id", escape(join.invite_id)),
            Detail::labelled("admin key fingerprint", escape(&join.key.fingerprint())),
            Detail::labelled(
                "admin key kind, as this device reports it",
                escape(join.kind),
            ),
            Detail::labelled("read key fingerprint", escape(&join.read_key.fingerprint())),
            Detail::labelled("seal key fingerprint", seal),
            Detail::labelled("signed at", moment(join.signed_at)),
        ],
    )?;
    Ok(decoded(NAMESPACE, request, description))
}

/// The checks of a join against what this device holds (pairing.md, "The device join object"). A device with a baseline
/// signs no join, because a rerun resends the stored one. The owner compared the anchor's tenant with the inviting
/// device's, so a join for another tenant would spend the owner's key on another account. With no anchor, the
/// description shows the tenant. A helper that answers `seal-pub` signs a join only with its answer as the `seal_key`.
fn hold_to_state(context: &Context, join: &Join<'_>) -> Result<(), JoinFault> {
    if context.policy.is_some() {
        return Err(JoinFault::BaselineHeld);
    }
    if let Some(anchor) = context.anchor()
        && anchor.tenant() != join.tenant
    {
        return Err(JoinFault::Tenant {
            join: Quoted::new(join.tenant),
            anchor: Quoted::new(anchor.tenant()),
        });
    }
    if !context.holds_own_seal_key(join.seal_key.as_ref(), SealRule::Answer) {
        return Err(JoinFault::SealKeyNotAnswered);
    }
    Ok(())
}

/// The key line of the field `field`, which a join writes with no comment (pairing.md, "The device join object"), with
/// `why` as the refusal of anything else.
fn bare_key(document: &Document, field: &str, why: &'static str) -> Result<KeyLine, Refusal> {
    let key = document.key_line(field, why)?;
    if key.comment().is_some() {
        return Err(document.refuse(why));
    }
    Ok(key)
}
