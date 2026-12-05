//! The admin keys and the read keys of the owner, which the policy document and the key list write as the same objects
//! (policydoc.md, "The admin key object" and "The read key object") and hold to the same rules: a key has 1 role, a read
//! key is a software or Secure Enclave key, the seal keys are distinct, and the labels and devices fit together
//! (policydoc.md rules 2 and 3, and "The rules of the key list"). Each rule has its 1 owner here, so that a key that the
//! policy refuses is refused in a list, and the other way round.
//!
//! The rules are split where the policy document puts the rules for its other keys between them: [`claim_keys`] and
//! [`check_seal_keys`] are rule 2, which has more keys to claim in a policy, and [`check_labels`] is rule 3 less the
//! threshold, which a list has none of.

use std::collections::HashSet;

use super::keys::{Claimed, require_type};
use super::typed::{Typed, key_line};
use super::{Fault, Reason};
use crate::canonical::{Field, Object, Schema};
use crate::names::check_account_name;
use crate::{KeyLine, KeyType, SealKey};

type Outcome = Result<(), Fault>;

const STR: Schema = Schema::Str;
/// The most admin keys, and the most read keys, that a policy document or a key list has.
pub(crate) const MAX_KEYS: usize = 16;

const ADMIN_KEY: [Field; 3] = [
    Field::required("key", STR),
    Field::required("kind", STR),
    Field::required("label", STR),
];
const READ_KEY: [Field; 3] = [
    Field::required("device", STR),
    Field::required("key", STR),
    Field::optional("seal_key", STR),
];

/// The array of admin keys, as a field of a policy document or a key list has it. Whether the field is required is the
/// document's.
pub(crate) const ADMIN_KEYS: Schema = Schema::list_at_most(&Schema::Object(&ADMIN_KEY), MAX_KEYS);
/// The array of read keys.
pub(crate) const READ_KEYS: Schema = Schema::list_at_most(&Schema::Object(&READ_KEY), MAX_KEYS);

/// The kind of an admin key that the owner designated as a recovery key (policydoc.md, "Recovery keys").
pub(crate) const RECOVERY_KIND: &str = "recovery";
/// The kind of an admin key that the owner's tool recorded as a key file (policydoc.md, "Admin keys").
pub(crate) const KEY_FILE_KIND: &str = "software";
/// The kinds of an admin key.
pub(crate) const ADMIN_KINDS: [&str; 5] = ["se", "sk", KEY_FILE_KIND, RECOVERY_KIND, "device"];
/// A read key signs with no touch, so it is a software or Secure Enclave key and never a FIDO key.
pub(crate) const READ_KEY_TYPES: [KeyType; 2] = [KeyType::Ed25519, KeyType::EcdsaP256];

/// An admin key with the owner's name for it.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct AdminKey {
    /// The public key.
    pub key: KeyLine,
    /// The owner's name for the key.
    pub label: String,
    /// How the owner's tool recorded that the key is held, which no check, gate or decision may rely on except to take
    /// trust away ([`AdminKey::is_key_file`]), or `recovery`, which is the owner's signed designation of the key's role
    /// and which the chain's recovery rule reads.
    pub kind: String,
}

impl AdminKey {
    /// Whether the owner designated the key as a recovery key.
    pub(crate) fn is_recovery(&self) -> bool {
        self.kind == RECOVERY_KIND
    }

    /// Whether the owner's tool recorded the key as a key file, which a closure leaves out (signin.md, "What a closure
    /// needs"), because a stolen file signs with `ssh-keygen` and never meets a signer's prompt. The kind is the owner's
    /// claim, so it is read only to count a key less, never more.
    pub(crate) fn is_key_file(&self) -> bool {
        self.kind == KEY_FILE_KIND
    }
}

/// The key of 1 owner device that signs read tokens and revokes agents.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ReadKey {
    /// The public key.
    pub key: KeyLine,
    /// The label of the admin key of the device that holds it.
    pub device: String,
    /// The key that the other owner devices seal an invite's secret to.
    pub seal_key: Option<SealKey>,
}

pub(crate) fn read_admin_key(object: &Object) -> Typed<AdminKey> {
    Ok(AdminKey {
        key: key_line(object.string("key")?, "an admin key")?,
        label: object.string("label")?.to_owned(),
        kind: object.string("kind")?.to_owned(),
    })
}

pub(crate) fn read_read_key(object: &Object) -> Typed<ReadKey> {
    let seal_key = object.string("seal_key")?;
    Ok(ReadKey {
        key: key_line(object.string("key")?, "a read key")?,
        device: object.string("device")?.to_owned(),
        seal_key: (!seal_key.is_empty())
            .then(|| {
                SealKey::parse(seal_key).map_err(|fault| Fault::key("a read key's seal key", fault))
            })
            .transpose()?,
    })
}

/// Gives each admin key, and then each read key, to its role in `claimed`, and holds the read keys to the key types of
/// their role. No key appears twice, in 1 field or in 2, and an admin key that is also a read key is a key that 2 roles
/// hold.
pub(crate) fn claim_keys<'a>(
    claimed: &mut Claimed<'a>,
    admin: &'a [AdminKey],
    read: &'a [ReadKey],
) -> Outcome {
    for key in admin {
        claimed.claim("an admin key", &key.key)?;
    }
    for key in read {
        require_type("a read key", &key.key, &READ_KEY_TYPES)?;
        claimed.claim("a read key", &key.key)?;
    }
    Ok(())
}

/// No 2 read keys share a seal key, so that an invite sealed to 1 device opens on that device alone, and no seal key
/// is the point of a P-256 key of any field, so that no key both signs and opens seals. A seal key is no key line, so
/// it is compared only with the other seal keys and with the points of the keys in `claimed`, which must hold every key
/// of the document.
pub(crate) fn check_seal_keys(claimed: &Claimed<'_>, read: &[ReadKey]) -> Outcome {
    let mut sealing_points = HashSet::new();
    for seal in read.iter().filter_map(|key| key.seal_key.as_ref()) {
        if claimed.holds_p256_point(seal.point()) {
            return Err(Fault::new(
                Reason::Key,
                "a seal key is the point of a P-256 key, and a key does not both sign and open seals",
            ));
        }
        if !sealing_points.insert(seal.point()) {
            return Err(Fault::new(
                Reason::Key,
                "2 read keys have 1 seal key, and a seal key belongs to 1 device",
            ));
        }
    }
    Ok(())
}

/// Each label is an account name that no other admin key has, each kind is one of the 5, each read key's device is the
/// label of an admin key, and no device has 2 read keys.
pub(crate) fn check_labels(admin: &[AdminKey], read: &[ReadKey]) -> Outcome {
    let mut labels = HashSet::new();
    for key in admin {
        check_account_name(&key.label)
            .map_err(|fault| Fault::name("an admin key's label", fault))?;
        if !labels.insert(key.label.as_str()) {
            return Err(Fault::invalid("2 admin keys have 1 label"));
        }
        if !ADMIN_KINDS.contains(&key.kind.as_str()) {
            return Err(Fault::invalid(
                "an admin key's kind is not se, sk, software, recovery or device",
            ));
        }
    }
    let mut devices = HashSet::new();
    for key in read {
        if !labels.contains(key.device.as_str()) {
            return Err(Fault::invalid(
                "a read key's device is the label of no admin key",
            ));
        }
        if !devices.insert(key.device.as_str()) {
            return Err(Fault::invalid("a device has 2 read keys"));
        }
    }
    Ok(())
}
