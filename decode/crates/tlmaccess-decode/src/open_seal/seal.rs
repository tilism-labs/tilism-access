//! The seal (agentdoc.md, "The seal"): its closed schema, its caps and "The rules of the seal", which step 1 of
//! `open-seal` holds it to. The name rules are the decoder's own owners', so a seal's `tenant`, `device`, `invite_id`
//! and `key` are judged by the same code as every other document's.

use crate::base64;
use crate::canonical::{self, Field, Limits, Object, Schema, push_string};
use crate::names::{check_account_name, check_hex16, check_tenant_uuid};
use crate::seal_key::SealKey;

use super::{OpenSealRefusal, SealReason};

/// The most bytes of a seal (agentdoc.md, "The seal object").
pub(super) const MAX_BYTES: usize = 8 << 10;

/// The most entries of a seal, 1 for each read key that a policy may hold.
const MAX_RECIPIENTS: usize = 16;

/// The bytes of an entry's `sealed`: HPKE's encapsulated key, a P-256 point of 65 bytes, then the ciphertext of the
/// 32-byte nonce E and its 16-byte tag.
pub(super) const ENC_BYTES: usize = 65;
pub(super) const NONCE_BYTES: usize = 32;
const TAG_BYTES: usize = 16;
pub(super) const CIPHERTEXT_BYTES: usize = NONCE_BYTES + TAG_BYTES;
const SEALED_BYTES: usize = ENC_BYTES + CIPHERTEXT_BYTES;

const ENTRY: [Field; 3] = [
    Field::required("device", Schema::Str),
    Field::required("key", Schema::Str),
    Field::required("sealed", Schema::Str),
];

/// The array of seal entry objects. 17 entries or more are over its cap.
const RECIPIENTS: Schema = Schema::list_at_most(&Schema::Object(&ENTRY), MAX_RECIPIENTS);

/// The seal object, in UTF-16 order.
pub(super) static FIELDS: [Field; 4] = [
    Field::required("invite_id", Schema::Str),
    Field::required("recipients", RECIPIENTS),
    Field::required("tenant", Schema::Str),
    Field::required("version", Schema::Uint),
];

/// The caps of pkg/agentdoc's `sealLimits`. The depth holds the seal, `recipients` and an entry, the longest key is
/// `recipients`, and the longest string is a `sealed` of 152 bytes, which is base64 and has nothing to escape. The 69
/// values are the seal object and its 4 fields, and 4 for each of 16 entries (the object and its 3 fields). The memory
/// bound is the reference's 16 KiB, about 1.9 times the 8,740 bytes that this reader charges for the largest legal seal
/// of 5,050 bytes, which `tests/open_seal.rs` decodes.
pub(super) const LIMITS: Limits = Limits {
    max_bytes: MAX_BYTES,
    max_depth: 3,
    max_key: 10,
    max_string: SEALED_BYTES.div_ceil(3) * 4,
    max_entries: MAX_RECIPIENTS,
    max_values: 69,
    max_held: 16 << 10,
};

/// 1 entry of a seal, held to its rules.
pub(super) struct Entry<'a> {
    pub(super) device: &'a str,
    /// The entry's `key` as the seal spells it, which is its 1 spelling, for the associated data.
    pub(super) key_text: &'a str,
    pub(super) key: SealKey,
    /// HPKE's encapsulated key, which is not yet known to be a point.
    pub(super) enc: [u8; ENC_BYTES],
    /// The ciphertext of E and then its tag.
    pub(super) ciphertext: [u8; CIPHERTEXT_BYTES],
}

/// The 2 parts of `sealed`, when it is the standard padded base64 of exactly [`SEALED_BYTES`] bytes.
fn split_sealed(sealed: &str) -> Option<([u8; ENC_BYTES], [u8; CIPHERTEXT_BYTES])> {
    let bytes = base64::decode_canonical(sealed)?;
    let (enc, ciphertext) = bytes.split_first_chunk::<ENC_BYTES>()?;
    Some((*enc, ciphertext.try_into().ok()?))
}

/// A seal that decoded and met "The rules of the seal".
pub(super) struct Seal<'a> {
    invite_id: &'a str,
    tenant: &'a str,
    version: u64,
    pub(super) recipients: Vec<Entry<'a>>,
}

/// Reads `bytes` under the seal's schema and caps. [`super::open_seal`] answers a seal over 8,192 bytes as framing
/// before it calls this, so a `Limit` here is a cap inside the schema, such as 17 recipients.
pub(super) fn read(bytes: &[u8]) -> Result<Object, OpenSealRefusal> {
    Ok(canonical::read(bytes, &LIMITS, &FIELDS)?)
}

impl<'a> Seal<'a> {
    /// Holds `object`, which [`read`] gave, to "The rules of the seal", in the order of pkg/agentdoc's
    /// `Seal.validate`: the tenant, the `invite_id`, the version and the count of recipients, and then each entry's
    /// `device`, its order, its `key` and its `sealed`.
    pub(super) fn of(object: &'a Object) -> Result<Self, OpenSealRefusal> {
        let tenant = object.string("tenant")?;
        check_tenant_uuid(tenant).map_err(|_| SealReason::Name)?;
        let invite_id = object.string("invite_id")?;
        check_hex16(invite_id).map_err(|_| SealReason::Invalid)?;
        let version = object.uint("version")?;
        let list = object.list("recipients")?;
        if version == 0 || list.is_empty() {
            return Err(SealReason::Invalid.into());
        }
        let mut recipients: Vec<Entry<'a>> = Vec::with_capacity(list.len());
        for value in list {
            let entry = value.as_object()?;
            let device = entry.string("device")?;
            check_account_name(device).map_err(|_| SealReason::Name)?;
            // Bytes, as pkg/agentdoc compares them, so a device twice is out of order too.
            if recipients.last().is_some_and(|last| last.device >= device) {
                return Err(SealReason::Invalid.into());
            }
            let key_text = entry.string("key")?;
            let key = SealKey::parse(key_text).map_err(|_| SealReason::Key)?;
            let (enc, ciphertext) =
                split_sealed(entry.string("sealed")?).ok_or(SealReason::Invalid)?;
            recipients.push(Entry {
                device,
                key_text,
                key,
                enc,
                ciphertext,
            });
        }
        Ok(Self {
            invite_id,
            tenant,
            version,
            recipients,
        })
    }

    /// The associated data of the entry of `device` (agentdoc.md, "The construction"): the canonical JSON of its
    /// `device`, the seal's `invite_id`, the `invite_key`, the recipients in the seal's order as objects of `device` and
    /// `key`, and the seal's `tenant` and `version`, with its members in byte order. pkg/agentdoc's `sealAAD` is the
    /// reference, and the open vector is what shows that the 2 write the same bytes.
    pub(super) fn associated_data(&self, device: &str, invite_key: &str) -> Vec<u8> {
        let mut out = String::from(r#"{"device":"#);
        push_string(&mut out, device);
        out.push_str(r#","invite_id":"#);
        push_string(&mut out, self.invite_id);
        out.push_str(r#","invite_key":"#);
        push_string(&mut out, invite_key);
        out.push_str(r#","recipients":["#);
        for (index, entry) in self.recipients.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(r#"{"device":"#);
            push_string(&mut out, entry.device);
            out.push_str(r#","key":"#);
            push_string(&mut out, entry.key_text);
            out.push('}');
        }
        out.push_str(r#"],"tenant":"#);
        push_string(&mut out, self.tenant);
        out.push_str(r#","version":"#);
        out.push_str(&self.version.to_string());
        out.push('}');
        out.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use crate::canonical::check_schema;

    #[test]
    fn the_seal_schema_has_plain_names_in_utf16_order_and_no_cap_of_0() {
        if let Err(rule) = check_schema(&super::FIELDS) {
            panic!("the seal schema, field {rule}");
        }
    }
}
