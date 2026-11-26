//! The framing of a `sign-host-certs` request (signer.md, "`sign-host-certs`", steps 1 and 2): the request line, then the 4
//! chunks of the policy pair, n bundle chunks, k host-key pairs, and the bytes to sign of at least 1 certificate. It reads
//! lengths, and the preimage of each pair, and decodes no document.

use super::line::Line;
use crate::batch::{
    BATCH_LIMIT, FramingFault, Publish, SIGN_HOST_CERTS, publish_of, split, within_limit,
};
use crate::refusal::Refusal;
use crate::wire;

/// A request that is framed.
pub(super) struct Request<'a> {
    pub(super) line: Line,
    /// The policy pair, the key list pair and the k host-key pairs, which are the documents of the `sign-publish` that
    /// follows. It holds no bundle pair, because a bundle here has no preimage, and no login certificate.
    pub(super) publish: Publish<'a>,
    /// The n bundles of that publish, each as its canonical bytes with `host_cert` left out, in the order they came.
    pub(super) bundles: Vec<&'a [u8]>,
    /// The bytes to sign of each certificate, in the order they came. There is at least 1.
    pub(super) certificates: Vec<&'a [u8]>,
}

fn framing(fault: FramingFault) -> Refusal {
    Refusal::Framing {
        batch: SIGN_HOST_CERTS.name,
        fault,
    }
}

/// Reads `stdin` as a request. The line comes before any other chunk is read, because a later version may frame the
/// chunks after it another way.
///
/// # Errors
///
/// [`Refusal::UnknownCommand`] for a request of another version, and [`Refusal::Framing`] for the first rule that the
/// request breaks: a line that breaks the form, a chunk that is cut short, too few chunks for the documents that the line
/// counts, chunks that leave no certificate, a pair whose preimage is not the one for its message, and a pair that is
/// not a `tlmaccess-host-key` pair.
pub(super) fn read(stdin: &[u8]) -> Result<Request<'_>, Refusal> {
    let mut rest = within_limit(stdin, BATCH_LIMIT).map_err(framing)?;
    let first = wire::read_string(&mut rest).ok_or(framing(FramingFault::CutShort))?;
    let line = Line::parse(first)?;
    let chunks = split(&SIGN_HOST_CERTS, rest).map_err(framing)?;
    let too_few = || framing(FramingFault::TooFewChunks);
    let (pair, chunks) = chunks.split_at_checked(4).ok_or_else(too_few)?;
    let (bundles, chunks) = chunks.split_at_checked(line.n).ok_or_else(too_few)?;
    let (host_keys, certificates) = chunks
        .split_at_checked(line.k.saturating_mul(2))
        .ok_or_else(too_few)?;
    if certificates.is_empty() {
        return Err(framing(FramingFault::NoCertificate));
    }
    let publish = publish_of(&SIGN_HOST_CERTS, &[pair, host_keys].concat()).map_err(framing)?;
    if !publish.bundles.is_empty() {
        return Err(framing(FramingFault::Kind));
    }
    Ok(Request {
        line,
        publish,
        bundles: bundles.to_vec(),
        certificates: certificates.to_vec(),
    })
}
