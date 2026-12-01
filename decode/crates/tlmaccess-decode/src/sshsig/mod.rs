//! SSHSIG in the decoder (sshsig.md): the stdin of `sign --message-stdin`, and the check of a signature.
//!
//! [`stdin`] reads what the helper is asked to sign. [`verify`] and [`verify_quorum`] hold a detached signature to
//! sshsig.md, with the reason that sshsig.md names for each refusal, so that a signed document is read only when the
//! keys that the caller trusts signed it. They are the Rust twin of `pkg/sshsig` in the Go core and check the same
//! vectors of `testvectors/sshsig`.
//!
//! Each rule has 1 owner. [`armor`] reads the text, [`blob`] the decoded bytes, [`scheme`] the signature field, and
//! [`eddsa`], [`ecdsa`] and [`pkcs1`] the signature itself, which is the only part that a crate checks for us.

mod armor;
mod blob;
mod digest;
mod ecdsa;
mod eddsa;
mod pkcs1;
mod quorum;
mod reason;
mod scheme;
mod stdin;
mod verify;

pub(crate) use armor::SHORTEST as SHORTEST_ARMOR;
pub(crate) use quorum::{Accepted, accepted_quorum, claimed_signers};
pub(crate) use stdin::{Request, bind, open, preimage};

pub use quorum::verify_quorum;
pub use reason::Reason;
pub use verify::verify;

/// The namespace that the armored signature `armored` claims, which `follow` reads to group the entries of a request
/// before it verifies any of them (bundle.md, "Signed objects and namespaces"). It reads the armor and the blob as
/// [`verify`] does and checks no key and no signature, so the answer is a claim and only chooses which keys to verify
/// with.
///
/// # Errors
///
/// `Armor` or `Format` where [`verify`] refuses with them, and `Namespace` for a namespace outside the grammar.
pub(crate) fn namespace_of(armored: &[u8]) -> Result<String, Reason> {
    blob::Blob::read(armored)?
        .claimed_namespace()
        .map(str::to_owned)
}

/// Checks that `field`, a signature field as a certificate ends with it (the format and the signature bytes, each a
/// string), is a signature of `key` over `data`. It is the check that a blob's signature field gets, by the same code,
/// for a signature that has no armor around it.
///
/// # Errors
///
/// The [`Reason`] of the first check that fails, as [`verify`] gives it.
pub(crate) fn verify_field(key: &crate::KeyLine, field: &[u8], data: &[u8]) -> Result<(), Reason> {
    scheme::verify(key, field, data)
}

/// The 6 bytes that start every SSHSIG preimage and blob.
pub(crate) const MAGIC: &[u8] = b"SSHSIG";

/// Refuses `to_sign`, which a call signs as the bytes to sign of a certificate, when it starts with [`MAGIC`], so that no
/// SSHSIG is ever signed without its message check (signer.md, "`sign`"). The stdin of a plain `sign`, the login
/// certificate of a publish and each certificate of `sign-host-certs` are all signed that way.
///
/// # Errors
///
/// [`Refusal::PlainSshsig`].
pub(crate) fn refuse_preimage(to_sign: &[u8]) -> Result<(), crate::Refusal> {
    if to_sign.starts_with(MAGIC) {
        Err(crate::Refusal::PlainSshsig)
    } else {
        Ok(())
    }
}

/// The namespace as text, if it follows the grammar of sshsig.md: non-empty, with ASCII letters, digits, `.`, `_`
/// and `-` only. The grammar is ASCII, so the bytes are valid UTF-8 whenever it holds.
pub(crate) fn namespace_text(bytes: &[u8]) -> Option<&str> {
    let allowed = |byte: &u8| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-');
    if bytes.is_empty() || !bytes.iter().all(allowed) {
        return None;
    }
    std::str::from_utf8(bytes).ok()
}
