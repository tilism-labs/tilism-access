//! The signature blob: what the armored text decodes to (sshsig.md, "The signature blob").

use super::digest::Hash;
use super::{MAGIC, Reason, armor, namespace_text};
use crate::wire;

/// The only version of the blob.
const VERSION: u32 = 1;

/// A blob that is read and nothing else: its fields are claims by whoever made the bytes, until the checks of
/// [`super::verify`] have held them against the key and the message.
pub(super) struct Blob {
    /// The signing key in the SSH wire format.
    pub(super) key: Vec<u8>,
    namespace: Vec<u8>,
    /// The name of the algorithm that hashes the message, which is not read until the message is hashed.
    pub(super) hash: Vec<u8>,
    /// The signature field, laid out as its key type says.
    pub(super) signature: Vec<u8>,
}

impl Blob {
    /// Reads the armor and the blob of `armored`, and costs no hash.
    ///
    /// The blob starts with `SSHSIG` and version 1, has the 5 fields that sshsig.md lists with nothing after the last
    /// one, and has an empty reserved field, which OpenSSH ignores and a verifier here cannot interpret.
    pub(super) fn read(armored: &[u8]) -> Result<Self, Reason> {
        let raw = armor::decode(armored)?;
        let mut rest = raw.strip_prefix(MAGIC).ok_or(Reason::Format)?;
        if wire::read_u32(&mut rest) != Some(VERSION) {
            return Err(Reason::Format);
        }
        let mut field = || {
            wire::read_string(&mut rest)
                .map(<[u8]>::to_vec)
                .ok_or(Reason::Format)
        };
        let key = field()?;
        let namespace = field()?;
        let reserved = field()?;
        let hash = field()?;
        let signature = field()?;
        if !rest.is_empty() || !reserved.is_empty() {
            return Err(Reason::Format);
        }
        Ok(Self {
            key,
            namespace,
            hash,
            signature,
        })
    }

    /// The namespace that the blob claims, which is a claim by whoever made the bytes. It is in the grammar of sshsig.md,
    /// or the reason is `Namespace`.
    pub(super) fn claimed_namespace(&self) -> Result<&str, Reason> {
        namespace_text(&self.namespace).ok_or(Reason::Namespace)
    }

    /// Refuses a blob that is for a namespace other than `namespace`, byte for byte.
    pub(super) fn in_namespace(&self, namespace: &str) -> Result<(), Reason> {
        if self.namespace == namespace.as_bytes() {
            Ok(())
        } else {
            Err(Reason::Namespace)
        }
    }

    /// What the signature covers: the namespace, an empty reserved field, the hash algorithm and the hash of the
    /// message (sshsig.md, "What a signature commits to"). It is built from the namespace of the blob, so a caller
    /// has to have checked [`Blob::in_namespace`] first.
    pub(super) fn signed_data(&self, hash: Hash, digest: &[u8]) -> Vec<u8> {
        let mut data = MAGIC.to_vec();
        for field in [
            self.namespace.as_slice(),
            b"".as_slice(),
            hash.name(),
            digest,
        ] {
            push_string(&mut data, field);
        }
        data
    }
}

/// Appends `bytes` as a string. A length over `u32::MAX` has no encoding, and none of the fields here comes close,
/// because a blob is at most 16 KiB and the digest is at most 64 bytes. The length saturates, so that were it ever
/// reached, the data would not be what a signer signed and would fail to verify.
fn push_string(out: &mut Vec<u8>, bytes: &[u8]) {
    let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(bytes);
}
