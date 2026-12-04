//! What the 2 documents share in which a new owner device brings its keys, the device join of `device-invite` and the
//! join request of `device-signin` (pairing.md, "The device join object" and "The join request object"): the tenant,
//! the admin key that signs the document, its kind, the read key and the seal key, and the checks of the document
//! against what the signing device holds. Each rule has its 1 owner here, as `checkDeviceKeys` is the Go twin's.

use crate::document::{ADMIN_KINDS, Document, READ_KEY_TYPES, RECOVERY_KIND};
use crate::key_line::KeyLine;
use crate::names::check_tenant_uuid;
use crate::refusal::{JoinFault, Refusal};
use crate::request::{Context, SealRule};
use crate::seal_key::SealKey;
use crate::show::quoted_account;

/// The words that start the helper's stderr when it refuses a join for what this device holds (signer.md, "Answers").
const REFUSAL: &str = "refusing to sign this join";

/// The fields of a new device that pass pairing.md's rules of the fields, with `key` this call's key.
pub(super) struct NewDevice<'a> {
    pub(super) tenant: &'a str,
    pub(super) key: KeyLine,
    pub(super) kind: &'a str,
    pub(super) read_key: KeyLine,
}

impl<'a> NewDevice<'a> {
    /// Reads `tenant`, `key`, `kind` and `read_key` of `document` and holds each to its rule, and `key` to `own_key` by
    /// its encoding, because the new admin key signs the document and a signature by any other key is not the device's.
    pub(super) fn read(document: &'a Document, own_key: &KeyLine) -> Result<Self, Refusal> {
        let tenant = document.name(
            "tenant",
            check_tenant_uuid,
            "the tenant is not a UUID in its 1 spelling",
        )?;
        let key = bare_key(
            document,
            "key",
            "the key is not exactly 1 public key in its 1 spelling, with no comment",
        )?;
        if key.wire() != own_key.wire() {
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
        // device included (pairing.md, step 5 of each approver's steps), so a document that breaks it can never be
        // approved.
        if read_key.wire() == key.wire() {
            return Err(
                document.refuse("the read_key is the key, and a policy holds no key in 2 places")
            );
        }
        Ok(Self {
            tenant,
            key,
            kind,
            read_key,
        })
    }
}

/// The seal key that `text`, the document's `seal_key`, spells.
pub(super) fn seal_key(document: &Document, text: &str) -> Result<SealKey, Refusal> {
    SealKey::parse(text)
        .map_err(|_| document.refuse("the seal_key is not a P-256 point in its 1 spelling"))
}

/// The checks of a new device's document against what this device holds (pairing.md, "The device join object", which
/// the join request takes because it is the same act of joining this device). A device with a baseline signs no join,
/// because a rerun resends the stored document. The owner compared the anchor's tenant with the inviting device's, so a
/// document for another tenant would spend the owner's key on another account. With no anchor, the description shows
/// the tenant. A helper that answers `seal-pub` signs a document only with its answer as the `seal_key`, because the
/// approver publishes that key as the device's own.
///
/// # Errors
///
/// A [`Refusal::Batch`] with signer.md's `refusing to sign this join` and the [`JoinFault`] of the first check that
/// fails.
pub(super) fn hold_to_state(
    context: &Context,
    tenant: &str,
    seal_key: Option<&SealKey>,
) -> Result<(), Refusal> {
    held(context, tenant, seal_key).map_err(|fault| Refusal::Batch {
        answer: REFUSAL,
        cause: Box::new(Refusal::DeviceJoin(fault)),
    })
}

fn held(context: &Context, tenant: &str, seal_key: Option<&SealKey>) -> Result<(), JoinFault> {
    if context.policy.is_some() {
        return Err(JoinFault::BaselineHeld);
    }
    if let Some(anchor) = context.anchor()
        && anchor.tenant() != tenant
    {
        return Err(JoinFault::Tenant {
            join: quoted_account(tenant),
            anchor: quoted_account(anchor.tenant()),
        });
    }
    if !context.holds_own_seal_key(seal_key, SealRule::Answer) {
        return Err(JoinFault::SealKeyNotAnswered);
    }
    Ok(())
}

/// The key line of the field `field`, which a new device writes with no comment (pairing.md), with `why` as the refusal
/// of anything else.
fn bare_key(document: &Document, field: &str, why: &'static str) -> Result<KeyLine, Refusal> {
    let key = document.key_line(field, why)?;
    if key.comment().is_some() {
        return Err(document.refuse(why));
    }
    Ok(key)
}
