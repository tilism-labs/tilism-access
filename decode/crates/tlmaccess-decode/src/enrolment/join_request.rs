//! The join request (pairing.md, "The join request"): what a new owner device that signed in sends to ask the owner's
//! other devices to add it, in `device-signin`. Its new admin key `key` signs it, so the helper's key is `key` and
//! nothing else. It carries the whole device, its label included, and the commitment over the device's nonce.
//!
//! The Go twin of the field rules is `agentdoc.DecodeJoinRequest`, with `checkDeviceKeys` for the keys and
//! `names.ValidAccount` for the label.

use super::new_device::{NewDevice, hold_to_state, seal_key};
use crate::canonical::{Field, Limits, Schema};
use crate::decoded::Decoded;
use crate::description::{Description, Detail};
use crate::document::{Document, decoded};
use crate::headline::{Class, Headline, Line, Name, order, reason_from};
use crate::names::{check_account_name, check_hash, check_hex16, is_digest};
use crate::refusal::Refusal;
use crate::request::Context;
use crate::seal_key::SealKey;
use crate::show::{account_name, number, tenant_sentence};
use crate::sshsig::Request;
use crate::text::{Text, escape};
use crate::utc::moment;

pub(crate) const NAMESPACE: &str = "tlmaccess-join-request";

/// The fields in UTF-16 order, as pairing.md lists them. Every one is required.
pub(super) static FIELDS: [Field; 11] = [
    Field::required("commit", Schema::Str),
    Field::required("head", Schema::Str),
    Field::required("key", Schema::Str),
    Field::required("kind", Schema::Str),
    Field::required("label", Schema::Str),
    Field::required("read_key", Schema::Str),
    Field::required("request_id", Schema::Str),
    Field::required("seal_key", Schema::Str),
    Field::required("tenant", Schema::Str),
    Field::required("ts", Schema::Uint),
    Field::required("version", Schema::Uint),
];

/// 2,048 bytes (pairing.md). A string is at most the 1,024 bytes of a key line as written, which `key` fills in the
/// largest legal request of 1,673 bytes, and `tests/device_enrolment.rs` decodes that request. The memory bound is the
/// device join's, whose largest legal document has 7 of these 11 fields and costs 1,740 bytes.
const LIMITS: Limits = Limits {
    max_bytes: 2 << 10,
    max_depth: 1,
    max_key: 10,
    max_string: 1024,
    max_entries: 11,
    max_values: 12,
    max_held: 4 << 10,
};

/// A request whose fields have passed pairing.md's rules of the fields.
struct JoinRequest<'a> {
    device: NewDevice<'a>,
    label: &'a str,
    request_id: &'a str,
    commit: &'a str,
    head: &'a str,
    version: u64,
    seal_key: SealKey,
    signed_at: u64,
}

impl<'a> JoinRequest<'a> {
    /// Reads the fields of `document` and holds each to its rule, and `key` to the key of `context`.
    fn read(document: &'a Document, context: &Context) -> Result<Self, Refusal> {
        let device = NewDevice::read(document, context)?;
        let label = document.name(
            "label",
            check_account_name,
            "the label is not an account name",
        )?;
        let request_id = document.name(
            "request_id",
            check_hex16,
            "the request_id is not 32 lower-case hexadecimal digits",
        )?;
        let commit = document.string("commit")?;
        if !is_digest(commit) {
            return Err(document.refuse("the commit is not 64 lower-case hexadecimal digits"));
        }
        let head = document.name(
            "head",
            check_hash,
            "the head is not sha256: and 64 lower-case hexadecimal digits",
        )?;
        let version = document.uint("version")?;
        if version == 0 {
            return Err(document.refuse("the version is 0, and a policy's version is from 1"));
        }
        // Unlike the device join's, the request's seal_key is required, so the empty string is no absence.
        let seal_key = seal_key(document, document.string("seal_key")?)?;
        Ok(Self {
            device,
            label,
            request_id,
            commit,
            head,
            version,
            seal_key,
            signed_at: document.uint("ts")?,
        })
    }
}

/// Describes a join request by signer.md's fixed form ("Approval headlines"), "Ask your other device to add this device
/// as <label>", because the approving device's publish adds the device and the request does not. The label reaches the
/// headline only as a [`Name`]. A device that holds no anchor shows the tenant open, as it does for a device join, and
/// the policy that the request commits to, the commitment, the request and the keys are in the details, because the
/// owner compares none of them and the codes do. The details call the request's `head` the policy, because no approval
/// tells the owner of a head.
///
/// # Errors
///
/// The refusals of pairing.md's rules of the fields, each with a sentence that says which, a `key` that is not this
/// call's key, because a signature by any other key is not the request's, and a `read_key` that is the `key`. A
/// [`Refusal::Batch`] with signer.md's `refusing to sign this join` and a [`crate::JoinFault`] for a device that holds
/// a baseline, for a request of another tenant than the anchor's ([`Context::with_anchor`]), and for a `seal_key` that
/// is not the helper's `seal-pub` answer ([`Context::with_seal_pub`]).
pub(crate) fn describe(context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    let document = Document::read(NAMESPACE, request.message, &LIMITS, &FIELDS)?;
    let join = JoinRequest::read(&document, context)?;
    let device = &join.device;
    hold_to_state(context, device.tenant, Some(&join.seal_key))?;
    let label = Name::account(join.label)?;
    let headline = Headline::new(
        "label",
        Line::name(&label),
        0,
        Some(Class::Widens),
        Line::join([
            Line::fixed("Ask your other device to add this device as "),
            Line::name(&label),
        ]),
    );
    let headlines = order(Vec::new(), vec![vec![headline]], Vec::new());
    let description = Description::new(
        reason_from(&headlines),
        Text::fixed("Join request"),
        headlines,
        context
            .anchor()
            .is_none()
            .then(|| tenant_sentence(device.tenant)),
        vec![
            Detail::labelled("tenant", account_name(device.tenant)),
            Detail::labelled("request id", escape(join.request_id)),
            Detail::labelled("policy version", number(join.version)),
            Detail::labelled("policy hash", escape(join.head)),
            Detail::labelled("commitment", escape(join.commit)),
            Detail::labelled("admin key fingerprint", escape(&device.key.fingerprint())),
            Detail::labelled(
                "admin key kind, as this device reports it",
                escape(device.kind),
            ),
            Detail::labelled(
                "read key fingerprint",
                escape(&device.read_key.fingerprint()),
            ),
            Detail::labelled("seal key fingerprint", escape(&join.seal_key.fingerprint())),
            Detail::labelled("signed at", moment(join.signed_at)),
        ],
    )?;
    Ok(decoded(NAMESPACE, request, description))
}
