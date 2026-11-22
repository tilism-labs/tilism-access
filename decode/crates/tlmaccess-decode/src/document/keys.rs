//! The rule that a key has 1 role, and the key types that a role allows (policydoc.md rule 2, bundle.md "Key lines").

use std::collections::HashSet;

use super::Fault;
use crate::{Curve, KeyIdentity, KeyLine, KeyType};

/// The coordinator's sync key is software.
pub(crate) const SYNC_KEY_TYPES: [KeyType; 1] = [KeyType::Ed25519];

/// The identities of the keys of the document so far. A key and its FIDO twin have 1 identity, so they count as 1
/// key.
#[derive(Default)]
pub(crate) struct Claimed<'a>(HashSet<&'a KeyIdentity>);

impl<'a> Claimed<'a> {
    /// Gives `key`, which `place` names in a refusal, to its role. A key that another role holds is a `Key` refusal.
    pub(crate) fn claim(&mut self, place: &str, key: &'a KeyLine) -> Result<(), Fault> {
        if self.0.insert(key.identity()) {
            Ok(())
        } else {
            Err(Fault::new(
                super::Reason::Key,
                &format!("{place} is a key that another field holds, and a key has 1 role"),
            ))
        }
    }

    /// Whether a key of the document, whatever its role, is the P-256 key at `point`. A FIDO key counts as its plain
    /// twin, because they have 1 identity.
    pub(crate) fn holds_p256_point(&self, point: &[u8]) -> bool {
        self.0.contains(&KeyIdentity::Ecdsa {
            curve: Curve::P256,
            point: point.to_vec(),
        })
    }
}

/// Holds `key`, which `place` names in a refusal, to the key types that its role allows.
pub(crate) fn require_type(place: &str, key: &KeyLine, allowed: &[KeyType]) -> Result<(), Fault> {
    if allowed.contains(&key.key_type()) {
        Ok(())
    } else {
        Err(Fault::new(
            super::Reason::Key,
            &format!("{place} may not be a {} key", key.key_type().name()),
        ))
    }
}
