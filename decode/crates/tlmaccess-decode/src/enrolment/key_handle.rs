//! The key handle document (policydoc.md, "The key handle document"): the owner's statement that an encrypted key file
//! is the handle of 1 of its admin keys, which the coordinator keeps for a device that recovers.

use crate::canonical::{Field, Limits, Schema};
use crate::decoded::Decoded;
use crate::description::{Description, Detail};
use crate::document::{Document, decoded};
use crate::headline::{KeyName, Line, reason_from};
use crate::key_line::KeyType;
use crate::names::{check_account_name, check_tenant_uuid};
use crate::policy::Stored;
use crate::refusal::Refusal;
use crate::request::Context;
use crate::show::account_name;
use crate::sshsig::Request;
use crate::text::{Text, escape};
use crate::utc::moment;

use super::handle_file;

pub(crate) const NAMESPACE: &str = "tlmaccess-key-handle";

/// The fields in UTF-16 order, as policydoc.md lists them.
pub(super) static FIELDS: [Field; 5] = [
    Field::required("handle", Schema::Str),
    Field::required("key", Schema::Str),
    Field::required("label", Schema::Str),
    Field::required("tenant", Schema::Str),
    Field::required("ts", Schema::Uint),
];

/// 12,288 bytes, and strings of 8,192 bytes as written, which the `handle` fills (policydoc.md). The memory bound is a
/// few times what the largest legal document costs, and `tests/enrolment.rs` decodes that document.
const LIMITS: Limits = Limits {
    max_bytes: 12 << 10,
    max_depth: 1,
    max_key: 8,
    max_string: 8 << 10,
    max_entries: 5,
    max_values: 6,
    max_held: 64 << 10,
};

/// Describes a key handle document by signer.md's fixed form ("Approval headlines"), which names the key as the stored
/// head holds it, so a label that the document gives the key never names it there. The label, the fingerprint, the
/// tenant and the time are in the details, and the handle itself is not shown, because it is bytes that no person can
/// read and that opens only with the security key and the passphrase.
///
/// # Errors
///
/// [`Refusal::Malformed`] for a document or a field that breaks a rule of policydoc.md, and [`Refusal::StoredPolicy`]
/// for a stored policy that is not what its head says.
pub(crate) fn describe(context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    let document = Document::read(NAMESPACE, request.message, &LIMITS, &FIELDS)?;
    let tenant = document.name(
        "tenant",
        check_tenant_uuid,
        "the tenant is not a UUID in its 1 spelling",
    )?;
    let label = document.name(
        "label",
        check_account_name,
        "the label is not an account name",
    )?;
    let key = document.key_line(
        "key",
        "the key is not exactly 1 public key in its 1 spelling",
    )?;
    if key.key_type() != KeyType::SkEcdsaP256 {
        return Err(document.refuse("the key is not an sk-ecdsa-sha2-nistp256@openssh.com key"));
    }
    let signed_at = document.uint("ts")?;
    handle_file::check(document.string("handle")?, &key).map_err(|why| document.refuse(why))?;
    let stored = context.policy.as_ref().map(Stored::open).transpose()?;
    let named = KeyName::of(&key, stored.as_ref().map(Stored::doc))?;

    let headlines = vec![Line::join([
        Line::fixed("Keep the key handle of "),
        Line::key(&named),
        Line::fixed(" at your coordinator"),
    ])];
    let description = Description::new(
        reason_from(&headlines),
        Text::fixed("Key handle"),
        headlines,
        None,
        vec![
            Detail::labelled("label", escape(label)),
            Detail::labelled("key fingerprint", escape(&key.fingerprint())),
            Detail::labelled("tenant", account_name(tenant)),
            Detail::labelled("signed at", moment(signed_at)),
        ],
    )?;
    Ok(decoded(NAMESPACE, request, description))
}
