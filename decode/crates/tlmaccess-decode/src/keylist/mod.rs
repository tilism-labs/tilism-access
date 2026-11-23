//! The key list (policydoc.md, "The key list"): the owner's statement of the admin keys and read keys of 1 policy, which
//! the owner's tool signs beside the policy, in the namespace `tlmaccess-keylist`. A device that joins or recovers
//! learns from it which keys the owner holds.
//!
//! [`KeyList::parse`] reads the bytes with the canonical reader, under the schema of [`FIELDS`] and the caps of
//! [`Limits::KEY_LIST`], and holds the list to the rules that need nothing else: the grammars of the tenant, the
//! version and the policy hash, at least 1 admin key, and the rules that hold the keys in a policy document, which
//! [`crate::document`] owns. It reads the list without deciding who signed it, which is the verifier's, and without
//! deciding that it is the list of any policy, which is [`KeyList::of`] and the signing helper's comparison.
//!
//! A list is the list of a policy when it is the list that the policy gives (policydoc.md, "The rules of the key list").
//! [`KeyList::of`] and [`KeyList::encode`] build that list, so a caller that holds the policy compares the bytes it is
//! shown with the bytes that these give, which covers the tenant, the version, the hash and the keys in their order with
//! 1 comparison. The `tlmaccess-keylist` row of the namespace table is described by `describe`.

mod describe;

use crate::canonical::{self, Field, Limits, Schema, push_string};
use crate::document::{
    ADMIN_KEYS, AdminKey, Claimed, Fault, READ_KEYS, ReadKey, Typed, check_labels,
    check_recovery_cap, check_seal_keys, check_tenant, check_version, claim_keys, objects,
    read_admin_key, read_read_key,
};
use crate::names::check_hash;
use crate::policy::Doc;

pub(crate) use describe::{describe, read, tie};

/// The SSHSIG namespace of a key list. It names the signer's role, which is the admin keys of the
/// policy that the list names.
pub const NAMESPACE: &str = "tlmaccess-keylist";

/// The key list object, in UTF-16 order, read with [`Limits::KEY_LIST`].
pub static FIELDS: [Field; 5] = [
    Field::required("admin_keys", ADMIN_KEYS),
    Field::required("policy", Schema::Str),
    Field::optional("read_keys", READ_KEYS),
    Field::required("tenant", Schema::Str),
    Field::required("version", Schema::Uint),
];

/// A key list that [`KeyList::parse`] accepted, or that [`KeyList::of`] made of a policy document.
///
/// Holding one proves only what the constructor checked. It is not trusted until its signature has verified, and not
/// the list of any policy until its bytes equal those of the list that the policy gives.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct KeyList {
    /// The tenant of the policy, so that a list of 1 tenant cannot be given to another that has the same owner.
    pub tenant: String,
    /// The version of the policy that `policy` names.
    pub version: u64,
    /// The hash of the policy document that the list is signed beside, as a `previous` is spelled.
    pub policy: String,
    /// The admin keys of that policy, in its order.
    pub admin_keys: Vec<AdminKey>,
    /// The read keys of that policy, in its order.
    pub read_keys: Vec<ReadKey>,
}

impl KeyList {
    /// Reads `message`, the exact bytes that were signed in `namespace`, as a key list.
    ///
    /// The bytes are trusted only as far as their source is: this decides neither who signed them nor which policy they
    /// belong to. It refuses a `namespace` other than `tlmaccess-keylist`, so a message that was signed for another
    /// purpose is never read as a list.
    ///
    /// # Errors
    ///
    /// A [`Fault`] with [`Reason::Namespace`](crate::document::Reason::Namespace) for another namespace, the reason of
    /// the canonical reader for a message that is not canonical or breaks the schema or a cap (`Limit` for a message
    /// over 73,728 bytes, which is checked before anything is parsed), `Name` for a tenant that is not a tenant ID or a
    /// label that is not an account name, `Key` for a key that the rules of a policy refuse, and `Invalid` for the rest.
    /// `SchemaMisuse` is a bug of this module and no document causes it.
    pub fn parse(namespace: &str, message: &[u8]) -> Result<Self, Fault> {
        if namespace != NAMESPACE {
            return Err(Fault::namespace("key list", NAMESPACE));
        }
        let object = canonical::read(message, &Limits::KEY_LIST, &FIELDS)?;
        let list = Self {
            tenant: object.string("tenant")?.to_owned(),
            version: object.uint("version")?,
            policy: object.string("policy")?.to_owned(),
            admin_keys: objects(object.list("admin_keys")?, read_admin_key)?,
            read_keys: objects(object.list("read_keys")?, read_read_key)?,
        };
        list.check()?;
        Ok(list)
    }

    /// The key list of the policy `doc`, whose bytes hash to `policy`, which is that hash spelled as a `previous` is:
    /// `sha256:` and 64 lower-case hexadecimal digits. It is the owner's tool's `NewKeyList`.
    #[must_use]
    pub fn of(doc: &Doc, policy: &str) -> Self {
        Self {
            tenant: doc.tenant.clone(),
            version: doc.version,
            policy: policy.to_owned(),
            admin_keys: doc.admin_keys.clone(),
            read_keys: doc.read_keys.clone(),
        }
    }

    /// The canonical bytes of the list, which are the bytes that a signer signs: the owner's tool's `EncodeKeyList`.
    /// A list that [`KeyList::parse`] accepted encodes to the bytes it was read from.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = String::from(r#"{"admin_keys":"#);
        push_array(&mut out, &self.admin_keys, |out, admin| {
            push_object(
                out,
                &[
                    ("key", &admin.key.line()),
                    ("kind", &admin.kind),
                    ("label", &admin.label),
                ],
            );
        });
        out.push_str(r#","policy":"#);
        push_string(&mut out, &self.policy);
        if !self.read_keys.is_empty() {
            out.push_str(r#","read_keys":"#);
            push_array(&mut out, &self.read_keys, |out, read| {
                let mut members = vec![("device", read.device.clone()), ("key", read.key.line())];
                members.extend(read.seal_key.iter().map(|seal| ("seal_key", seal.text())));
                push_object(out, &members);
            });
        }
        out.push_str(r#","tenant":"#);
        push_string(&mut out, &self.tenant);
        out.push_str(r#","version":"#);
        out.push_str(&self.version.to_string());
        out.push('}');
        out.into_bytes()
    }

    /// The rules of the key list that need nothing but the list, in the order of the reference reader.
    fn check(&self) -> Typed<()> {
        check_tenant(&self.tenant)?;
        check_version(self.version)?;
        check_hash(&self.policy).map_err(|_| {
            Fault::invalid("the policy is not sha256: and 64 lower-case hexadecimal digits")
        })?;
        if self.admin_keys.is_empty() {
            return Err(Fault::invalid(
                "admin_keys has no keys, and a policy has at least 1",
            ));
        }
        let mut claimed = Claimed::default();
        claim_keys(&mut claimed, &self.admin_keys, &self.read_keys)?;
        check_seal_keys(&claimed, &self.read_keys)?;
        check_labels(&self.admin_keys, &self.read_keys)?;
        check_recovery_cap(&self.admin_keys)
    }
}

/// Appends the object of the string members `members`, which are given in key order.
fn push_object<V: AsRef<str>>(out: &mut String, members: &[(&str, V)]) {
    out.push('{');
    for (index, (name, value)) in members.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        push_string(out, name);
        out.push(':');
        push_string(out, value.as_ref());
    }
    out.push('}');
}

/// Appends the array of `items`, each written by `push`.
fn push_array<T>(out: &mut String, items: &[T], push: impl Fn(&mut String, &T)) {
    out.push('[');
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        push(out, item);
    }
    out.push(']');
}
