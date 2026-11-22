//! The request line of `sign-host-certs` (signer.md, "`sign-host-certs`"), which is the first chunk:
//! `tlmaccess-host-certs 3 <nonce> <expiry> <n> <k>`, with single spaces and no trailing newline.

use super::fault::HostCertsFault;
use crate::batch::{FramingFault, SIGN_HOST_CERTS};
use crate::refusal::Refusal;

const NAME: &[u8] = b"tlmaccess-host-certs";
/// The only version that this helper implements. A line of another decimal version is `unknown command`, so that a later
/// version may change what follows the line.
const VERSION: &[u8] = b"3";
/// How far ahead of the helper's clock a request may expire, in seconds (signer.md, step 3).
const MAX_LIFE: i64 = 120;

/// The line of a request, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Line {
    /// The nonce, which the app spends so that a request is approved at most once.
    pub(super) nonce: [u8; 32],
    /// The Unix second after which the request is refused.
    pub(super) expiry: i64,
    /// How many bundle chunks follow the policy pair and the key list pair.
    pub(super) n: usize,
    /// How many `tlmaccess-host-key` pairs follow the bundles.
    pub(super) k: usize,
}

impl Line {
    /// Reads the first chunk of a request.
    ///
    /// # Errors
    ///
    /// [`Refusal::UnknownCommand`] when the first token is the name and the second is a decimal version other than 3, and
    /// the framing fault [`FramingFault::RequestLine`] for any other line that breaks the form.
    pub(super) fn parse(chunk: &[u8]) -> Result<Self, Refusal> {
        let mut tokens = chunk.split(|byte| *byte == b' ');
        if tokens.next() == Some(NAME)
            && let Some(version) = tokens.next()
            && decimal(version).is_some()
            && version != VERSION
        {
            return Err(Refusal::UnknownCommand);
        }
        Self::version_3(chunk).ok_or(Refusal::Framing {
            batch: SIGN_HOST_CERTS.name,
            fault: FramingFault::RequestLine,
        })
    }

    /// The line of version 3, which has no bound of its own: the chunk is no longer than the request's, and each token is
    /// held to a value of a fixed size (64 digits, an `i64`, a `usize`), so a line that is longer than the form is refused
    /// by its tokens.
    fn version_3(chunk: &[u8]) -> Option<Self> {
        let mut tokens = chunk.split(|byte| *byte == b' ');
        let (name, version, nonce, expiry, n, k) = (
            tokens.next()?,
            tokens.next()?,
            tokens.next()?,
            tokens.next()?,
            tokens.next()?,
            tokens.next()?,
        );
        if tokens.next().is_some() || name != NAME || version != VERSION {
            return None;
        }
        Some(Self {
            nonce: lower_hex_nonce(nonce)?,
            expiry: decimal(expiry)?.parse().ok()?,
            n: decimal(n)?.parse().ok()?,
            k: decimal(k)?.parse().ok()?,
        })
    }

    /// Refuses a request that says it carries more bundles or more host-key pairs than the policy has servers, `servers`
    /// being the policy's count. It is found after the policy is read, because the policy is read after the line.
    pub(super) fn check_counts(&self, servers: usize) -> Result<(), FramingFault> {
        if self.n > servers {
            Err(FramingFault::BundleCount)
        } else if self.k > servers {
            Err(FramingFault::HostKeyCount)
        } else {
            Ok(())
        }
    }

    /// Refuses a request that has expired or is good for more than 2 minutes, by the helper's clock `now`.
    pub(super) fn check_window(&self, now: i64) -> Result<(), HostCertsFault> {
        if self.expiry <= now {
            Err(HostCertsFault::Expired)
        } else if self.expiry.saturating_sub(now) > MAX_LIFE {
            Err(HostCertsFault::TooFar)
        } else {
            Ok(())
        }
    }
}

/// `token` as text if it is decimal digits with no sign and no leading zero, so that 1 number has 1 spelling.
fn decimal(token: &[u8]) -> Option<&str> {
    let ok = !token.is_empty()
        && token.iter().all(u8::is_ascii_digit)
        && (token.len() == 1 || token.first() != Some(&b'0'));
    ok.then(|| std::str::from_utf8(token).ok()).flatten()
}

/// The 32 bytes of exactly 64 lower-case hexadecimal digits.
fn lower_hex_nonce(token: &[u8]) -> Option<[u8; 32]> {
    let digits = <&[u8; 64]>::try_from(token).ok()?;
    let mut nonce = [0; 32];
    for (byte, pair) in nonce.iter_mut().zip(digits.as_chunks::<2>().0) {
        *byte = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(nonce)
}

fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The request line of the worked example in signer.md.
    const EXAMPLE: &[u8] = b"tlmaccess-host-certs 3 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1798761600 2 0";

    #[test]
    fn the_request_line_of_the_spec_example_reads_as_its_nonce_expiry_and_counts() {
        let line = Line::parse(EXAMPLE).expect("the line of the example");
        assert_eq!(line.expiry, 1_798_761_600);
        assert_eq!((line.n, line.k), (2, 0));
        assert_eq!(&line.nonce[..4], &[0x01, 0x23, 0x45, 0x67]);
        assert_eq!(line.nonce[31], 0xef);
    }
}
