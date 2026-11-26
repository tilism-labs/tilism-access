//! The armor of a signature: the text that wraps the blob (sshsig.md, "The armor").

use super::Reason;
use crate::base64;

const HEADER: &str = "-----BEGIN SSH SIGNATURE-----\n";
/// The footer with the line feed that ends the last base64 line, so that a footer is only ever found after a line.
const FOOTER: &str = "\n-----END SSH SIGNATURE-----";
/// The longest armored signature. A signature holds 1 key and 1 signature, which is under 5,120 bytes even for a
/// 16,384-bit RSA key.
const MAX_LEN: usize = 16_384;
/// The shortest text that [`decode`] reads at all: the header and the footer, with no line between them.
pub(crate) const SHORTEST: usize = HEADER.len() + FOOTER.len();

/// The blob that `armored` holds, if `armored` is exactly 1 block in the 1 spelling that sshsig.md accepts: the header
/// first, base64 lines that are not empty and have no carriage return, and the footer last, followed by at most 1 line
/// feed. The width of the lines is not read. The base64 is the 1 text that encoding its bytes writes.
///
/// The length is checked before anything is read, so an input of any size costs a comparison.
pub(super) fn decode(armored: &[u8]) -> Result<Vec<u8>, Reason> {
    if armored.len() > MAX_LEN {
        return Err(Reason::Armor);
    }
    // Every byte outside ASCII is outside the base64 alphabet too, so a text that is not UTF-8 is refused here and
    // not later.
    let text = std::str::from_utf8(armored).map_err(|_| Reason::Armor)?;
    let rest = text.strip_prefix(HEADER).ok_or(Reason::Armor)?;
    let rest = rest.strip_suffix('\n').unwrap_or(rest);
    let body = rest.strip_suffix(FOOTER).ok_or(Reason::Armor)?;
    let mut encoded = String::with_capacity(body.len());
    for line in body.split('\n') {
        if line.is_empty() {
            return Err(Reason::Armor);
        }
        encoded.push_str(line);
    }
    // A carriage return is no base64 character, so the decoder refuses it where a decoder that skips whitespace would
    // not.
    base64::decode_canonical(&encoded).ok_or(Reason::Armor)
}
