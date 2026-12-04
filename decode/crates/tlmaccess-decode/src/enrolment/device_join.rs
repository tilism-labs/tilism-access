//! The device join (pairing.md, "The device join object"): what a new owner device sends to bring its keys to an open
//! device invite. The invite key signs it with the secret of the device token, which `tilism` holds, and the new admin
//! key `key` signs it to show that the device holds that key, so the helper's key is `key` and nothing else.
//!
//! The join carries no label, because the invite's `label` names the device, so the describer cannot show one.

use super::new_device::{NewDevice, hold_to_state, seal_key};
use crate::canonical::{Field, Limits, Schema};
use crate::decoded::Decoded;
use crate::description::{Description, Detail};
use crate::document::{Document, decoded};
use crate::headline::{Line, reason_from};
use crate::names::check_hex16;
use crate::refusal::Refusal;
use crate::request::Context;
use crate::seal_key::SealKey;
use crate::show::{account_name, tenant_sentence};
use crate::sshsig::Request;
use crate::text::{Text, escape};
use crate::utc::moment;

pub(crate) const NAMESPACE: &str = "tlmaccess-device-join";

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
    device: NewDevice<'a>,
    invite_id: &'a str,
    seal_key: Option<SealKey>,
    signed_at: u64,
}

impl<'a> Join<'a> {
    /// Reads the fields of `document` and holds each to its rule, and `key` to the key of `context`.
    fn read(document: &'a Document, context: &Context) -> Result<Self, Refusal> {
        let device = NewDevice::read(document, &context.key)?;
        let invite_id = document.name(
            "invite_id",
            check_hex16,
            "the invite_id is not 32 lower-case hexadecimal digits",
        )?;
        let seal_key = Some(document.string("seal_key")?)
            .filter(|text| !text.is_empty())
            .map(|text| seal_key(document, text))
            .transpose()?;
        Ok(Self {
            device,
            invite_id,
            seal_key,
            signed_at: document.uint("ts")?,
        })
    }
}

/// Describes a join by signer.md's fixed form ("Approval headlines"), because the approving device's publish adds the
/// device and the join does not. The join holds no label, which is the invite's, so the headline names none. A device
/// that holds no anchor shows the tenant open, because a join is the 1 document that a new device signs before it holds
/// any policy, so the tenant is what tells it where its keys go. One that holds an anchor has held the join to the
/// anchor's tenant, which the owner compared. The keys and the invite are in the details.
///
/// # Errors
///
/// The refusals of pairing.md's rules of the fields, each with a sentence that says which, a `key` that is not this
/// call's key, because a signature by any other key is not the join's, and a `read_key` that is the `key`. A
/// [`Refusal::Batch`] with signer.md's `refusing to sign this join` and a [`crate::JoinFault`] for a device that holds
/// a baseline, for a join of another tenant than the anchor's ([`Context::with_anchor`]), and for a `seal_key` that is
/// not the helper's `seal-pub` answer ([`Context::with_seal_pub`]), an absent one included.
pub(crate) fn describe(context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    let document = Document::read(NAMESPACE, request.message, &LIMITS, &FIELDS)?;
    let join = Join::read(&document, context)?;
    let device = &join.device;
    hold_to_state(context, device.tenant, join.seal_key.as_ref())?;
    // A device with no seal key approves as any owner device does and makes and approves no invite of either kind
    // (pairing.md), which the owner learns here, before the keys are sent.
    let seal = match &join.seal_key {
        Some(seal_key) => escape(&seal_key.fingerprint()),
        None => Text::fixed("none, so this device will make and approve no invite"),
    };
    let headlines = vec![Line::fixed(
        "Join this device to the account that invited it",
    )];
    let description = Description::new(
        reason_from(&headlines),
        Text::fixed("Device join"),
        headlines,
        context
            .anchor()
            .is_none()
            .then(|| tenant_sentence(device.tenant)),
        vec![
            Detail::labelled("tenant", account_name(device.tenant)),
            Detail::labelled("invite id", escape(join.invite_id)),
            Detail::labelled("admin key fingerprint", escape(&device.key.fingerprint())),
            Detail::labelled(
                "admin key kind, as this device reports it",
                escape(device.kind),
            ),
            Detail::labelled(
                "read key fingerprint",
                escape(&device.read_key.fingerprint()),
            ),
            Detail::labelled("seal key fingerprint", seal),
            Detail::labelled("signed at", moment(join.signed_at)),
        ],
    )?;
    Ok(decoded(NAMESPACE, request, description))
}
