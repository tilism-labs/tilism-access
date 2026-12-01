//! The stdin of `sign --message-stdin`: a length frame, an SSHSIG preimage and the message behind its hash
//! (spec/signer.md, "The subcommands"; sshsig.md, "What a signature commits to").
//!
//! [`open`] is the 1 owner of what makes that stdin acceptable. It returns a [`Request`] only when the frame, the
//! preimage and the binding between the preimage and the message all hold, so everything after it can trust that the
//! message is what the preimage's signature will cover.

use sha2::{Digest, Sha512};

use super::blob::signed_data;
use super::digest::Hash;
use super::{MAGIC, namespace_text};
use crate::refusal::{FrameFault, PreimageFault, Refusal};
use crate::text::Quoted;
use crate::wire;

/// The hash algorithm the helper signs, which is the one the reference signer writes (sshsig.md).
const HASH_ALGORITHM: &[u8] = b"sha512";
const SHA512_LEN: usize = 64;

/// A preimage and the message behind it, checked against each other.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Request<'a> {
    /// The namespace, which holds only letters, digits, `.`, `_` and `-`.
    pub namespace: &'a str,
    /// What the key signs.
    pub preimage: &'a [u8],
    /// What the preimage's hash commits to, which is never empty.
    pub message: &'a [u8],
}

/// Splits `stdin`, parses the preimage with nothing left over, and checks that its algorithm is sha512 and that its
/// hash is the sha512 of the message.
pub(crate) fn open(stdin: &[u8]) -> Result<Request<'_>, Refusal> {
    let (preimage, message) = split_frame(stdin)?;
    bind(preimage, message)
}

/// Parses `preimage` with nothing left over and checks that its algorithm is sha512 and that its hash is the sha512 of
/// `message`. It is [`open`] for a caller that already has the 2 parts, such as a pair of a batch.
pub(crate) fn bind<'a>(preimage: &'a [u8], message: &'a [u8]) -> Result<Request<'a>, Refusal> {
    let parsed = parse_preimage(preimage)?;
    if Sha512::digest(message).as_slice() != parsed.digest {
        return Err(Refusal::MessageMismatch);
    }
    Ok(Request {
        namespace: parsed.namespace,
        preimage,
        message,
    })
}

/// The preimage of `message` in `namespace` with the hash that the helper signs, which is the 1 preimage that [`bind`]
/// accepts for it. A helper signs it for a document that it builds itself and was not given a preimage for.
pub(crate) fn preimage(namespace: &str, message: &[u8]) -> Vec<u8> {
    signed_data(namespace.as_bytes(), Hash::Sha512, &Sha512::digest(message))
}

fn split_frame(stdin: &[u8]) -> Result<(&[u8], &[u8]), Refusal> {
    let (length, rest) = stdin
        .split_first_chunk::<4>()
        .ok_or(Refusal::Frame(FrameFault::TooShort))?;
    let past_end = || Refusal::Frame(FrameFault::LengthPastEnd);
    let length = usize::try_from(u32::from_be_bytes(*length)).map_err(|_| past_end())?;
    let (preimage, message) = rest.split_at_checked(length).ok_or_else(past_end)?;
    if message.is_empty() {
        return Err(Refusal::Frame(FrameFault::EmptyMessage));
    }
    Ok((preimage, message))
}

struct Parsed<'a> {
    namespace: &'a str,
    digest: &'a [u8],
}

fn parse_preimage(preimage: &[u8]) -> Result<Parsed<'_>, Refusal> {
    let mut rest = preimage
        .strip_prefix(MAGIC)
        .ok_or(Refusal::Preimage(PreimageFault::Magic))?;
    let namespace = read_string(&mut rest)?;
    let reserved = read_string(&mut rest)?;
    let algorithm = read_string(&mut rest)?;
    let digest = read_string(&mut rest)?;
    if !rest.is_empty() {
        return Err(Refusal::Preimage(PreimageFault::TrailingBytes));
    }
    let namespace =
        namespace_text(namespace).ok_or(Refusal::Preimage(PreimageFault::NamespaceGrammar))?;
    if !reserved.is_empty() {
        return Err(Refusal::Preimage(PreimageFault::ReservedNotEmpty));
    }
    if algorithm != HASH_ALGORITHM {
        return Err(Refusal::HashAlgorithm(Quoted::from_bytes(algorithm)));
    }
    if digest.len() != SHA512_LEN {
        return Err(Refusal::Preimage(PreimageFault::DigestLength));
    }
    Ok(Parsed { namespace, digest })
}

/// Reads 1 string from the front of `rest`. A field that is cut short, or whose length points past the end, is a
/// truncated preimage.
fn read_string<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8], Refusal> {
    wire::read_string(rest).ok_or(Refusal::Preimage(PreimageFault::Truncated))
}
