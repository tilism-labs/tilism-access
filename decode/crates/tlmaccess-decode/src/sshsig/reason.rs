//! Why a signature or a list of signatures is refused (sshsig.md, "Refusals").

use std::fmt;

/// The reason for a refusal. The variants carry the names that sshsig.md and the corpus give, so [`Reason::name`] can be
/// compared with a case's verdict, and they carry no text of the input, so a refusal that is shown cannot be spoofed.
///
/// A refusal of a trusted key line (`KeyLine`) is [`KeyFault`](crate::KeyFault)'s, because a verifier here takes keys
/// that were parsed already. The 4 reasons that name `ssh-keygen` belong to the component that runs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The text is not a well-formed SSH SIGNATURE block, or is over 16,384 bytes.
    Armor,
    /// The decoded blob or its signature field is not a canonical SSHSIG version 1.
    Format,
    /// The namespace asked for is empty or outside the grammar, or the signature is for another one.
    Namespace,
    /// The message hash algorithm is neither `sha256` nor `sha512`.
    HashAlgorithm,
    /// The signature format does not fit the key type, which includes RSA with SHA-1 and the
    /// `webauthn-sk-ecdsa-sha2-nistp256@openssh.com` format.
    SignatureAlgorithm,
    /// The key that made the signature is not among the trusted keys.
    UntrustedKey,
    /// The signature does not verify over the message.
    BadSignature,
    /// A FIDO signature has no user-presence flag.
    UserPresence,
    /// A list of signatures is empty or holds more than 16.
    SignatureCount,
    /// 2 signatures of a list carry the same signer.
    DuplicateSigner,
    /// Fewer distinct trusted signers than the caller needs made a good signature, or the caller needed none.
    /// `untrusted_key` is true when the list also held a signature by an untrusted key, so that a caller that expects
    /// a later document to introduce a signer can defer the list and not refuse it.
    Quorum { untrusted_key: bool },
}

impl Reason {
    /// The name that sshsig.md and the corpus give this reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Armor => "Armor",
            Self::Format => "Format",
            Self::Namespace => "Namespace",
            Self::HashAlgorithm => "HashAlgorithm",
            Self::SignatureAlgorithm => "SignatureAlgorithm",
            Self::UntrustedKey => "UntrustedKey",
            Self::BadSignature => "BadSignature",
            Self::UserPresence => "UserPresence",
            Self::SignatureCount => "SignatureCount",
            Self::DuplicateSigner => "DuplicateSigner",
            Self::Quorum { .. } => "Quorum",
        }
    }

    /// A sentence for a person about the reason. It is fixed text, so a refusal that carries it never holds text of the
    /// input.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::Armor => "the signature is not a well-formed SSH SIGNATURE block",
            Self::Format => "the signature is not a canonical SSHSIG version 1",
            Self::Namespace => "the namespace is not the one that was asked for",
            Self::HashAlgorithm => "the message hash algorithm is neither sha256 nor sha512",
            Self::SignatureAlgorithm => "the signature format does not fit the key type",
            Self::UntrustedKey => "the key that signed is not a trusted key",
            Self::BadSignature => "the signature does not verify over the message",
            Self::UserPresence => "the FIDO signature does not have the user-presence flag",
            Self::SignatureCount => "the list holds no signature or more than 16",
            Self::DuplicateSigner => "2 signatures of the list are by the same signer",
            Self::Quorum { .. } => "too few distinct trusted signers made a good signature",
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.name(), self.text())
    }
}

impl std::error::Error for Reason {}
