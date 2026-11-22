//! The hash that a signature commits to in place of the message (sshsig.md, "What a signature commits to").

use std::cell::OnceCell;

use sha2::{Digest, Sha256, Sha512};

/// The hash algorithms of the message, which are the only 2 that sshsig.md accepts.
#[derive(Debug, Clone, Copy)]
pub(super) enum Hash {
    Sha256,
    Sha512,
}

impl Hash {
    pub(super) fn from_name(name: &[u8]) -> Option<Self> {
        match name {
            b"sha256" => Some(Self::Sha256),
            b"sha512" => Some(Self::Sha512),
            _ => None,
        }
    }

    /// The name that the blob and the signed data write.
    pub(super) const fn name(self) -> &'static [u8] {
        match self {
            Self::Sha256 => b"sha256",
            Self::Sha512 => b"sha512",
        }
    }
}

/// The hashes of 1 message, each worked out once however many signatures are checked and not before the first one that
/// needs it, so that a signature that is refused before its hash is read costs none.
pub(super) struct Digests<'m> {
    message: &'m [u8],
    sha256: OnceCell<Vec<u8>>,
    sha512: OnceCell<Vec<u8>>,
}

impl<'m> Digests<'m> {
    pub(super) const fn new(message: &'m [u8]) -> Self {
        Self {
            message,
            sha256: OnceCell::new(),
            sha512: OnceCell::new(),
        }
    }

    pub(super) fn of(&self, hash: Hash) -> &[u8] {
        match hash {
            Hash::Sha256 => self
                .sha256
                .get_or_init(|| Sha256::digest(self.message).as_slice().to_vec()),
            Hash::Sha512 => self
                .sha512
                .get_or_init(|| Sha512::digest(self.message).as_slice().to_vec()),
        }
    }
}
